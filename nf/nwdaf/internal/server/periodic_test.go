// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// fakeScheduler is an in-memory server.Scheduler recording Arm/Cancel
// calls.
type fakeScheduler struct {
	mu      sync.Mutex
	arms    []armCall
	cancels []cancelCall
}

type armCall struct {
	entityKey string
	op        fsm.TimerOp
}

type cancelCall struct {
	entityKey string
	timerID   string
}

func (f *fakeScheduler) Arm(_ context.Context, entityKey string, op fsm.TimerOp) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.arms = append(f.arms, armCall{entityKey: entityKey, op: op})
	return nil
}

func (f *fakeScheduler) Cancel(_ context.Context, entityKey, timerID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancels = append(f.cancels, cancelCall{entityKey: entityKey, timerID: timerID})
	return nil
}

func (f *fakeScheduler) armCalls() []armCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]armCall(nil), f.arms...)
}

func (f *fakeScheduler) cancelCalls() []cancelCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]cancelCall(nil), f.cancels...)
}

// subscribeRaw POSTs a raw NnwdafEventsSubscription body and returns
// the response (caller closes).
func subscribeRaw(t *testing.T, srv *httptest.Server, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions",
		"application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	return resp
}

// periodicBody is a PERIODIC NF_LOAD subscription (TS 29.520
// §5.1.6.2.3: notificationMethod PERIODIC ⇒ repetitionPeriod).
func periodicBody(uri string, periodSeconds int) string {
	return `{"eventSubscriptions":[{"event":"NF_LOAD","notificationMethod":"PERIODIC","repetitionPeriod":` +
		itoa(periodSeconds) + `,"nfTypes":["SMF"]}],"notificationURI":"` + uri + `"}`
}

func itoa(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

// TestPeriodic_SubscribeArms: a subscription with notificationMethod
// PERIODIC arms the persistent repetition-period timer
// (entityKey=subscriptionId, ID "rep-period") for the requested
// period.
func TestPeriodic_SubscribeArms(t *testing.T) {
	sched := &fakeScheduler{}
	h := server.New(newMemState(), nil).
		WithCollector(&fakeCollector{samples: map[string][]telemetry.LoadSample{
			"SMF": {{LoadLevel: 60}},
		}}).
		WithScheduler(sched)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := subscribeRaw(t, srv, periodicBody("http://consumer/notif", 60))
	loc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("subscribe: status %d, want 201", resp.StatusCode)
	}
	subID := loc[len(loc)-36:]

	arms := sched.armCalls()
	if len(arms) != 1 {
		t.Fatalf("Arm calls = %d, want 1", len(arms))
	}
	if arms[0].entityKey != subID {
		t.Errorf("Arm entityKey = %q, want subscriptionId %q", arms[0].entityKey, subID)
	}
	if arms[0].op.ID != server.TimerIDRepPeriod {
		t.Errorf("Arm timer ID = %q, want %q", arms[0].op.ID, server.TimerIDRepPeriod)
	}
	if arms[0].op.After != 60*time.Second {
		t.Errorf("Arm After = %v, want 60s", arms[0].op.After)
	}
	if arms[0].op.OnFire.Type != server.EventRepPeriodDue {
		t.Errorf("Arm OnFire.Type = %d, want %d", arms[0].op.OnFire.Type, server.EventRepPeriodDue)
	}
}

// TestPeriodic_FloorApplied: a sub-floor repetitionPeriod is armed at
// the documented operational floor (10s) to protect etcd.
func TestPeriodic_FloorApplied(t *testing.T) {
	sched := &fakeScheduler{}
	h := server.New(newMemState(), nil).WithScheduler(sched)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := subscribeRaw(t, srv, periodicBody("http://consumer/notif", 1))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("subscribe: status %d, want 201", resp.StatusCode)
	}
	arms := sched.armCalls()
	if len(arms) != 1 || arms[0].op.After != 10*time.Second {
		t.Fatalf("Arm calls = %+v, want one with After=10s (floor)", arms)
	}
}

// TestPeriodic_FireNotifiesAndRearms: the scheduler fire re-loads the
// subscription, computes the current analytics through the
// GetAnalytics compute path (DCCF samples → mean load), delivers the
// notification and re-arms the timer.
func TestPeriodic_FireNotifiesAndRearms(t *testing.T) {
	hits := make(chan notifHit, 4)
	consumer := subscriberServer(t, "pcf", hits, http.StatusNoContent)
	defer consumer.Close()

	sched := &fakeScheduler{}
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"SMF": {{LoadLevel: 40}, {LoadLevel: 60}, {LoadLevel: 80}},
	}}
	h := server.New(newMemState(), nil).WithScheduler(sched).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := subscribeRaw(t, srv, periodicBody(consumer.URL+"/notif", 30))
	loc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	subID := loc[len(loc)-36:]

	h.HandlePeriodicFire(context.Background(), subID, fsm.Event{Type: server.EventRepPeriodDue})

	hit := waitHit(t, hits)
	if got := hit.body["subscriptionId"]; got != subID {
		t.Errorf("subscriptionId = %v, want %s", got, subID)
	}
	evs, ok := hit.body["eventNotifications"].([]any)
	if !ok || len(evs) != 1 {
		t.Fatalf("eventNotifications = %v, want 1 entry", hit.body["eventNotifications"])
	}
	ev := evs[0].(map[string]any)
	if ev["event"] != "NF_LOAD" {
		t.Errorf("event = %v, want NF_LOAD", ev["event"])
	}
	infos, ok := ev["nfLoadLevelInfos"].([]any)
	if !ok || len(infos) != 1 {
		t.Fatalf("nfLoadLevelInfos = %v, want 1 entry", ev["nfLoadLevelInfos"])
	}
	info := infos[0].(map[string]any)
	if info["nfType"] != "SMF" || info["nfLoadLevelAverage"] != float64(60) {
		t.Errorf("nfLoadLevelInfo = %v, want nfType=SMF avg=60 (fresh analytics)", info)
	}

	// Re-armed: subscribe Arm + fire re-Arm.
	arms := sched.armCalls()
	if len(arms) != 2 {
		t.Fatalf("Arm calls = %d, want 2 (initial + re-arm)", len(arms))
	}
	if arms[1].entityKey != subID || arms[1].op.After != 30*time.Second {
		t.Errorf("re-arm = %+v, want subID/30s", arms[1])
	}
}

// TestPeriodic_FireDeliveryFailure_Rearms: a failing consumer (500)
// does not drop the subscription or stop the periodic loop — the timer
// is re-armed and the next fire retries (§4.2.2.4.2 posture).
func TestPeriodic_FireDeliveryFailure_Rearms(t *testing.T) {
	hits := make(chan notifHit, 4)
	consumer := subscriberServer(t, "flaky", hits, http.StatusInternalServerError)
	defer consumer.Close()

	sched := &fakeScheduler{}
	h := server.New(newMemState(), nil).
		WithCollector(&fakeCollector{samples: map[string][]telemetry.LoadSample{
			"SMF": {{LoadLevel: 60}},
		}}).
		WithScheduler(sched)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := subscribeRaw(t, srv, periodicBody(consumer.URL+"/notif", 20))
	loc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	subID := loc[len(loc)-36:]

	h.HandlePeriodicFire(context.Background(), subID, fsm.Event{Type: server.EventRepPeriodDue})
	waitHit(t, hits) // delivery was attempted

	if arms := sched.armCalls(); len(arms) != 2 {
		t.Fatalf("Arm calls = %d, want 2 — the timer must re-arm despite the delivery failure", len(arms))
	}
	// Subscription survives: DELETE answers 204, not 404.
	req, _ := http.NewRequest(http.MethodDelete,
		srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions/"+subID, nil)
	dresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE after failed delivery: status %d, want 204", dresp.StatusCode)
	}
}

// TestPeriodic_StaleFire_Noop: a fire for a deleted (or never-known)
// subscription notifies nobody and does not re-arm.
func TestPeriodic_StaleFire_Noop(t *testing.T) {
	sched := &fakeScheduler{}
	h := server.New(newMemState(), nil).WithScheduler(sched)

	h.HandlePeriodicFire(context.Background(), "gone-sub-id", fsm.Event{Type: server.EventRepPeriodDue})

	if arms := sched.armCalls(); len(arms) != 0 {
		t.Errorf("Arm calls = %d, want 0 (stale fire must not re-arm)", len(arms))
	}
	if cancels := sched.cancelCalls(); len(cancels) != 1 || cancels[0].entityKey != "gone-sub-id" {
		t.Errorf("Cancel calls = %+v, want one defensive cancel for the stale entity", cancels)
	}
}

// TestPeriodic_UnsubscribeCancels: DELETE on a periodic subscription
// cancels the repetition-period timer.
func TestPeriodic_UnsubscribeCancels(t *testing.T) {
	sched := &fakeScheduler{}
	h := server.New(newMemState(), nil).WithScheduler(sched)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := subscribeRaw(t, srv, periodicBody("http://consumer/notif", 30))
	loc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	subID := loc[len(loc)-36:]

	req, _ := http.NewRequest(http.MethodDelete,
		srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions/"+subID, nil)
	dresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: status %d, want 204", dresp.StatusCode)
	}
	cancels := sched.cancelCalls()
	if len(cancels) != 1 || cancels[0].entityKey != subID || cancels[0].timerID != server.TimerIDRepPeriod {
		t.Fatalf("Cancel calls = %+v, want one for (subID, rep-period)", cancels)
	}
}

// TestPeriodic_UpdateAwayFromPeriodic_Cancels: a PUT that replaces the
// periodic subscription with a plain (THRESHOLD-default) one cancels
// the timer; a later stale fire is a no-op.
func TestPeriodic_UpdateAwayFromPeriodic_Cancels(t *testing.T) {
	sched := &fakeScheduler{}
	h := server.New(newMemState(), nil).WithScheduler(sched)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := subscribeRaw(t, srv, periodicBody("http://consumer/notif", 30))
	loc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	subID := loc[len(loc)-36:]

	put := `{"eventSubscriptions":[{"event":"NF_LOAD"}],"notificationURI":"http://consumer/notif"}`
	req, _ := http.NewRequest(http.MethodPut,
		srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions/"+subID,
		bytes.NewReader([]byte(put)))
	req.Header.Set("Content-Type", "application/json")
	presp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	_ = presp.Body.Close()
	if presp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: status %d, want 200", presp.StatusCode)
	}
	cancels := sched.cancelCalls()
	if len(cancels) != 1 || cancels[0].entityKey != subID {
		t.Fatalf("Cancel calls = %+v, want one for the updated subscription", cancels)
	}

	// A racing fire that still lands is a no-op (no re-arm, no notify).
	before := len(sched.armCalls())
	h.HandlePeriodicFire(context.Background(), subID, fsm.Event{Type: server.EventRepPeriodDue})
	if after := len(sched.armCalls()); after != before {
		t.Errorf("stale fire re-armed: %d -> %d Arm calls", before, after)
	}
}

// TestPeriodic_ValidationErrors pins the §5.1.6.2.3 shall-rules and
// the documented narrowings as 400s.
func TestPeriodic_ValidationErrors(t *testing.T) {
	h := server.New(newMemState(), nil).WithScheduler(&fakeScheduler{})
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	cases := []struct {
		name, body string
	}{
		{"PERIODIC without repetitionPeriod",
			`{"eventSubscriptions":[{"event":"NF_LOAD","notificationMethod":"PERIODIC","nfTypes":["SMF"]}],"notificationURI":"http://c/n"}`},
		{"PERIODIC NF_LOAD without nfTypes",
			`{"eventSubscriptions":[{"event":"NF_LOAD","notificationMethod":"PERIODIC","repetitionPeriod":30}],"notificationURI":"http://c/n"}`},
		{"PERIODIC SLICE_LOAD_LEVEL without snssais",
			`{"eventSubscriptions":[{"event":"SLICE_LOAD_LEVEL","notificationMethod":"PERIODIC","repetitionPeriod":30}],"notificationURI":"http://c/n"}`},
		{"PERIODIC on unsupported event (narrowed)",
			`{"eventSubscriptions":[{"event":"UE_MOBILITY","notificationMethod":"PERIODIC","repetitionPeriod":30}],"notificationURI":"http://c/n"}`},
		{"unknown notificationMethod",
			`{"eventSubscriptions":[{"event":"NF_LOAD","notificationMethod":"SOMETIMES"}],"notificationURI":"http://c/n"}`},
	}
	for _, tc := range cases {
		resp := subscribeRaw(t, srv, tc.body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", tc.name, resp.StatusCode)
		}
	}
}

// TestPeriodic_NoPeriodSubscriptionUnaffected pins the legacy path: a
// subscription without a repetition period never touches the
// scheduler, and a THRESHOLD/default subscription still gets the
// computation-triggered fan-out.
func TestPeriodic_NoPeriodSubscriptionUnaffected(t *testing.T) {
	hits := make(chan notifHit, 4)
	consumer := subscriberServer(t, "legacy", hits, http.StatusNoContent)
	defer consumer.Close()

	sched := &fakeScheduler{}
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"AMF": {{LoadLevel: 10}},
	}}
	h := server.New(newMemState(), nil).WithScheduler(sched).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	subID := subscribe(t, srv, "NF_LOAD", consumer.URL+"/notif")
	getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=AMF")
	hit := waitHit(t, hits) // event-triggered fan-out still fires
	if hit.body["subscriptionId"] != subID {
		t.Errorf("fan-out subscriptionId = %v, want %s", hit.body["subscriptionId"], subID)
	}

	if arms := sched.armCalls(); len(arms) != 0 {
		t.Errorf("Arm calls = %d, want 0 for a subscription without a repetition period", len(arms))
	}
	if cancels := sched.cancelCalls(); len(cancels) != 0 {
		t.Errorf("Cancel calls = %d, want 0 before Unsubscribe", len(cancels))
	}
}

// TestPeriodic_PeriodicSubscriptionSkipsEventFanOut: a PERIODIC event
// subscription is reported on its timer only (§5.1.6.3.3) — a fresh
// computation must not double-notify it.
func TestPeriodic_PeriodicSubscriptionSkipsEventFanOut(t *testing.T) {
	hits := make(chan notifHit, 4)
	periodic := subscriberServer(t, "periodic", hits, http.StatusNoContent)
	defer periodic.Close()
	threshold := subscriberServer(t, "threshold", hits, http.StatusNoContent)
	defer threshold.Close()

	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"SMF": {{LoadLevel: 50}},
	}}
	h := server.New(newMemState(), nil).WithScheduler(&fakeScheduler{}).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := subscribeRaw(t, srv, periodicBody(periodic.URL+"/notif", 30))
	_ = resp.Body.Close()
	subscribe(t, srv, "NF_LOAD", threshold.URL+"/notif")

	getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=SMF")
	hit := waitHit(t, hits)
	if hit.tag != "threshold" {
		t.Fatalf("event-triggered fan-out reached %q, want only the THRESHOLD subscriber", hit.tag)
	}
	select {
	case extra := <-hits:
		t.Fatalf("PERIODIC subscriber got an event-triggered notification (%q)", extra.tag)
	case <-time.After(300 * time.Millisecond):
	}
}
