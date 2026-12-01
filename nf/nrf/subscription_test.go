// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nrf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
)

// notifySink records NFStatusNotify callbacks the NRF delivers.
type notifySink struct {
	mu     sync.Mutex
	events []map[string]any
	srv    *httptest.Server
}

func newNotifySink() *notifySink {
	s := &notifySink{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		s.events = append(s.events, body)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	return s
}

func (s *notifySink) snapshot() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]map[string]any, len(s.events))
	copy(out, s.events)
	return out
}

// waitForEvent polls until at least n callbacks have arrived or the
// deadline passes (delivery is asynchronous/best-effort).
func (s *notifySink) waitForEvent(t *testing.T, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ev := s.snapshot(); len(ev) >= n {
			return ev
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("only %d NFStatusNotify callbacks arrived, want ≥%d", len(s.snapshot()), n)
	return nil
}

// TestNRF_Subscription_NotifyLifecycle proves Nnrf_NFManagement
// NFStatusSubscribe/Notify/Unsubscribe (TS 29.510 §5.2.2.5/.6): a
// consumer subscribes for AUSF events; registering an AUSF fires
// NF_REGISTERED, deregistering fires NF_DEREGISTERED; after an
// unsubscribe no further notifications arrive.
func TestNRF_Subscription_NotifyLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	app, stop := startNRF(t, dsn)
	defer stop()
	base := "http://" + app.SBIAddr()

	sink := newNotifySink()
	defer sink.srv.Close()

	// Subscribe for AUSF-type events.
	ausf := gen.NFType("AUSF")
	sd := gen.SubscriptionData{
		NfStatusNotificationUri: sink.srv.URL + "/callbacks/nf-status",
		ReqNfType:               &ausf,
	}
	blob, _ := json.Marshal(sd)
	resp, err := http.Post(base+"/nnrf-nfm/v1/subscriptions", "application/json", bytes.NewReader(blob))
	if err != nil {
		t.Fatalf("POST subscriptions: %v", err)
	}
	var created gen.SubscriptionData
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("CreateSubscription: status %d, want 201", resp.StatusCode)
	}
	if created.SubscriptionId == nil || *created.SubscriptionId == "" {
		t.Fatal("CreateSubscription: no subscriptionId assigned")
	}
	subID := *created.SubscriptionId

	// Register an AUSF → NF_REGISTERED.
	ausfID := uuid.New()
	if r := putProfile(t, base, ausfID, buildSampleProfile(ausfID, "AUSF")); r.StatusCode != http.StatusCreated {
		t.Fatalf("register AUSF: status %d, want 201", r.StatusCode)
	}
	ev := sink.waitForEvent(t, 1)
	if ev[0]["event"] != "NF_REGISTERED" {
		t.Fatalf("first event = %v, want NF_REGISTERED", ev[0]["event"])
	}

	// A different NF type must NOT notify this AUSF-scoped subscriber.
	udmID := uuid.New()
	_ = putProfile(t, base, udmID, buildSampleProfile(udmID, "UDM"))
	time.Sleep(500 * time.Millisecond)
	if got := len(sink.snapshot()); got != 1 {
		t.Fatalf("AUSF-scoped subscriber saw %d events after a UDM register, want 1", got)
	}

	// Deregister the AUSF → NF_DEREGISTERED.
	if r := deleteProfile(t, base, ausfID); r.StatusCode != http.StatusNoContent {
		t.Fatalf("deregister AUSF: status %d, want 204", r.StatusCode)
	}
	ev = sink.waitForEvent(t, 2)
	if ev[1]["event"] != "NF_DEREGISTERED" {
		t.Fatalf("second event = %v, want NF_DEREGISTERED", ev[1]["event"])
	}

	// Unsubscribe; a further AUSF register produces no callback.
	delReq, _ := http.NewRequest(http.MethodDelete, base+"/nnrf-nfm/v1/subscriptions/"+subID, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("RemoveSubscription: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("RemoveSubscription: status %d, want 204", delResp.StatusCode)
	}

	ausf2 := uuid.New()
	_ = putProfile(t, base, ausf2, buildSampleProfile(ausf2, "AUSF"))
	time.Sleep(500 * time.Millisecond)
	if got := len(sink.snapshot()); got != 2 {
		t.Fatalf("saw %d events after unsubscribe, want 2 (no more deliveries)", got)
	}

	// Second unsubscribe → 404.
	delReq2, _ := http.NewRequest(http.MethodDelete, base+"/nnrf-nfm/v1/subscriptions/"+subID, nil)
	delResp2, _ := http.DefaultClient.Do(delReq2)
	if delResp2 != nil {
		_ = delResp2.Body.Close()
		if delResp2.StatusCode != http.StatusNotFound {
			t.Fatalf("2nd RemoveSubscription: status %d, want 404", delResp2.StatusCode)
		}
	}

	// Sanity: the NF_DEREGISTERED body carried the instance URI.
	if !strings.Contains(ev[1]["nfInstanceUri"].(string), ausfID.String()) {
		t.Fatalf("NF_DEREGISTERED nfInstanceUri = %v, want to contain %s", ev[1]["nfInstanceUri"], ausfID)
	}
}
