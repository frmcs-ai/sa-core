// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// notifHit is one notification received by a mock subscriber.
type notifHit struct {
	tag  string
	body map[string]any
}

// subscriberServer is a mock NF consumer: it records every POSTed
// notification on hits and answers 204 (TS 29.520 §4.2.2.4.2).
func subscriberServer(t *testing.T, tag string, hits chan notifHit, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("subscriber %s: decode notification: %v", tag, err)
		}
		hits <- notifHit{tag: tag, body: body}
		w.WriteHeader(status)
	}))
}

// subscribe POSTs an NnwdafEventsSubscription and returns the
// subscription id from the Location header.
func subscribe(t *testing.T, srv *httptest.Server, event, notifURI string) string {
	t.Helper()
	raw := []byte(`{"eventSubscriptions":[{"event":"` + event + `"}],"notificationURI":"` + notifURI + `"}`)
	resp, err := http.Post(srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("subscribe: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	return loc[strings.LastIndex(loc, "/")+1:]
}

func waitHit(t *testing.T, hits chan notifHit) notifHit {
	t.Helper()
	select {
	case h := <-hits:
		return h
	case <-time.After(5 * time.Second):
		t.Fatal("no notification received within 5s")
		return notifHit{}
	}
}

// TestNotify_NFLoad_BodyPin pins the Nnwdaf_EventsSubscription_Notify
// body (TS 29.520 §4.2.2.4.2 / §5.1.6.2.4) for NF_LOAD: a fresh
// analytics computation POSTs an NnwdafEventsSubscriptionNotification
// to the subscriber's notificationURI, with the subscriptionId, an
// eventNotifications[0].event of NF_LOAD, and nfLoadLevelInfos carrying
// nfType / nfInstanceId / nfLoadLevelAverage / confidence
// (§5.1.6.2.31).
func TestNotify_NFLoad_BodyPin(t *testing.T) {
	hits := make(chan notifHit, 4)
	sub := subscriberServer(t, "pcf", hits, http.StatusNoContent)
	defer sub.Close()

	const inst = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"SMF": {{LoadLevel: 40, NFInstanceID: inst}, {LoadLevel: 60, NFInstanceID: inst}, {LoadLevel: 80, NFInstanceID: inst}},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	subID := subscribe(t, srv, "NF_LOAD", sub.URL+"/notif")
	getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=SMF")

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
	if ev["timeStampGen"] == nil || ev["expiry"] == nil {
		t.Errorf("timeStampGen/expiry missing: %v", ev)
	}
	infos, ok := ev["nfLoadLevelInfos"].([]any)
	if !ok || len(infos) != 1 {
		t.Fatalf("nfLoadLevelInfos = %v, want 1 entry", ev["nfLoadLevelInfos"])
	}
	info := infos[0].(map[string]any)
	if info["nfType"] != "SMF" {
		t.Errorf("nfType = %v, want SMF", info["nfType"])
	}
	if info["nfInstanceId"] != inst {
		t.Errorf("nfInstanceId = %v, want %s", info["nfInstanceId"], inst)
	}
	if info["nfLoadLevelAverage"] != float64(60) {
		t.Errorf("nfLoadLevelAverage = %v, want 60 (mean of 40,60,80)", info["nfLoadLevelAverage"])
	}
	if info["confidence"] != nil {
		t.Errorf("confidence = %v, want absent for observed-window average", info["confidence"])
	}
	// SLICE_LOAD_LEVEL payload must be absent for an NF_LOAD event
	// (§4.2.2.4.2: per-event payload attribute).
	if _, has := ev["sliceLoadLevelInfo"]; has {
		t.Errorf("NF_LOAD notification must not carry sliceLoadLevelInfo: %v", ev)
	}
}

// TestNotify_SliceLoadLevel_BodyPin pins the SLICE_LOAD_LEVEL
// notification payload: sliceLoadLevelInfo (§4.2.2.4.2 b) with
// loadLevelInformation and the snssais the analytic is about
// (SliceLoadLevelInformation, §5.1.6.2.6).
func TestNotify_SliceLoadLevel_BodyPin(t *testing.T) {
	hits := make(chan notifHit, 4)
	sub := subscriberServer(t, "consumer", hits, http.StatusNoContent)
	defer sub.Close()

	const snssai = "1-000001"
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		telemetry.SliceSubject(snssai): {{SNSSAI: snssai, LoadLevel: 30}, {SNSSAI: snssai, LoadLevel: 50}},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	subscribe(t, srv, "SLICE_LOAD_LEVEL", sub.URL+"/notif")
	getAnalytics(t, srv, "event-id=SLICE_LOAD_LEVEL&snssai="+snssai)

	hit := waitHit(t, hits)
	ev := hit.body["eventNotifications"].([]any)[0].(map[string]any)
	if ev["event"] != "SLICE_LOAD_LEVEL" {
		t.Errorf("event = %v, want SLICE_LOAD_LEVEL", ev["event"])
	}
	slli, ok := ev["sliceLoadLevelInfo"].(map[string]any)
	if !ok {
		t.Fatalf("sliceLoadLevelInfo missing: %v", ev)
	}
	if slli["loadLevelInformation"] != float64(40) {
		t.Errorf("loadLevelInformation = %v, want 40 (mean of 30,50)", slli["loadLevelInformation"])
	}
	snssais, ok := slli["snssais"].([]any)
	if !ok || len(snssais) != 1 {
		t.Fatalf("snssais = %v, want 1 entry", slli["snssais"])
	}
	sn := snssais[0].(map[string]any)
	if sn["sst"] != float64(1) || sn["sd"] != "000001" {
		t.Errorf("snssai = %v, want sst=1 sd=000001", sn)
	}
}

// TestNotify_EventMatch proves the subscription match is on the
// analytics event: with a SLICE_LOAD_LEVEL subscriber created before an
// NF_LOAD subscriber, an NF_LOAD computation notifies only the NF_LOAD
// subscriber (fan-out walks the index in creation order, so once the
// second subscriber's hit arrives the first was already evaluated and
// skipped).
func TestNotify_EventMatch(t *testing.T) {
	hits := make(chan notifHit, 4)
	subSlice := subscriberServer(t, "slice", hits, http.StatusNoContent)
	defer subSlice.Close()
	subNF := subscriberServer(t, "nf", hits, http.StatusNoContent)
	defer subNF.Close()

	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"AMF": {{LoadLevel: 10}},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	subscribe(t, srv, "SLICE_LOAD_LEVEL", subSlice.URL+"/notif") // must NOT fire
	subscribe(t, srv, "NF_LOAD", subNF.URL+"/notif")             // must fire

	getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=AMF")

	hit := waitHit(t, hits)
	if hit.tag != "nf" {
		t.Fatalf("notified subscriber %q, want only the NF_LOAD one", hit.tag)
	}
	select {
	case extra := <-hits:
		t.Fatalf("unexpected extra notification to %q", extra.tag)
	default:
	}
}

// TestNotify_DeliveryFailure_PipelineUnaffected: the subscriber answers
// 500 — the analytics response is still 200, the subscription survives
// (no drop-on-failure policy: the narrowed model has no failure
// bookkeeping, delivery is best-effort per §4.2.2.4.2), and the next
// fresh computation retries it.
func TestNotify_DeliveryFailure_PipelineUnaffected(t *testing.T) {
	hits := make(chan notifHit, 4)
	sub := subscriberServer(t, "flaky", hits, http.StatusInternalServerError)
	defer sub.Close()

	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"UPF": {{LoadLevel: 20}},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	subID := subscribe(t, srv, "NF_LOAD", sub.URL+"/notif")

	// getAnalytics fails the test itself unless the response is 200.
	getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=UPF")
	waitHit(t, hits) // delivery was attempted

	// Subscription still there: DELETE answers 204, not 404.
	req, _ := http.NewRequest(http.MethodDelete,
		srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions/"+subID, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE after failed delivery: status %d, want 204 (subscription must survive)", resp.StatusCode)
	}
}

// TestNotify_UnsubscribedNotNotified: after Unsubscribe (TS 29.520
// §4.2.2.3) the consumer receives nothing — the fan-out index entry is
// removed with the subscription.
func TestNotify_UnsubscribedNotNotified(t *testing.T) {
	hits := make(chan notifHit, 4)
	subGone := subscriberServer(t, "gone", hits, http.StatusNoContent)
	defer subGone.Close()
	subLive := subscriberServer(t, "live", hits, http.StatusNoContent)
	defer subLive.Close()

	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"PCF": {{LoadLevel: 70}},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	goneID := subscribe(t, srv, "NF_LOAD", subGone.URL+"/notif")
	subscribe(t, srv, "NF_LOAD", subLive.URL+"/notif")

	req, _ := http.NewRequest(http.MethodDelete,
		srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions/"+goneID, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_ = resp.Body.Close()

	getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=PCF")
	hit := waitHit(t, hits)
	if hit.tag != "live" {
		t.Fatalf("notified %q, want only the live subscriber", hit.tag)
	}
	select {
	case extra := <-hits:
		t.Fatalf("unsubscribed consumer still notified (%q)", extra.tag)
	default:
	}
}

// TestUpdateSubscription covers the PUT update (TS 29.520 §4.2.2.2.3):
// 200 with the updated representation, notifications then go to the new
// notificationURI (§4.2.2.2.3 NOTE 1); unknown id → 404; invalid event
// → 400.
func TestUpdateSubscription(t *testing.T) {
	hits := make(chan notifHit, 4)
	oldURI := subscriberServer(t, "old", hits, http.StatusNoContent)
	defer oldURI.Close()
	newURI := subscriberServer(t, "new", hits, http.StatusNoContent)
	defer newURI.Close()

	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"AUSF": {{LoadLevel: 15}},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	subID := subscribe(t, srv, "NF_LOAD", oldURI.URL+"/notif")

	// PUT the replacement pointing at the new consumer.
	put := func(id, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPut,
			srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions/"+id,
			bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PUT: %v", err)
		}
		return resp
	}
	resp := put(subID, `{"eventSubscriptions":[{"event":"NF_LOAD"}],"notificationURI":"`+newURI.URL+`/notif"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: status %d, want 200", resp.StatusCode)
	}
	var updated map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&updated)
	_ = resp.Body.Close()
	if updated["notificationURI"] != newURI.URL+"/notif" {
		t.Errorf("updated representation notificationURI = %v", updated["notificationURI"])
	}

	getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=AUSF")
	hit := waitHit(t, hits)
	if hit.tag != "new" {
		t.Fatalf("notification went to %q, want the updated URI", hit.tag)
	}

	// Unknown subscription → 404.
	resp = put("nope", `{"eventSubscriptions":[{"event":"NF_LOAD"}],"notificationURI":"http://x/n"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("PUT unknown id: status %d, want 404", resp.StatusCode)
	}

	// Invalid event → 400 (NwdafEvent enum, §5.1.6.2.3).
	resp = put(subID, `{"eventSubscriptions":[{"event":"NOT_AN_EVENT"}],"notificationURI":"http://x/n"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("PUT invalid event: status %d, want 400", resp.StatusCode)
	}
}

// TestCreateSubscription_InvalidEvent: Subscribe with an event outside
// the NwdafEvent enum (§5.1.6.2.3) is rejected with 400.
func TestCreateSubscription_InvalidEvent(t *testing.T) {
	h := server.New(newMemState(), nil)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions",
		"application/json",
		bytes.NewReader([]byte(`{"eventSubscriptions":[{"event":"NF_EE"}],"notificationURI":"http://x/n"}`)))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("subscribe NF_EE (not a NwdafEvent): status %d, want 400", resp.StatusCode)
	}
}
