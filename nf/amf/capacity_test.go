// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// capacity_test.go — the NWDAF NF_LOAD → Relative AMF Capacity loop:
// the load inversion onto the TS 38.413 §9.3.1.32 range, the poller's
// fetch→derive→apply cycle against a fake NWDAF (real nnwdaf.Client
// over httptest), and the poll-failure posture (capacity untouched).
// The nil-endpoint legacy pin — no poller built, configured value
// byte-identical in NG Setup Responses — is asserted wire-level in
// internal/ngap/amfconfigupdate_test.go (TestCurrentIdentity_FoldsLiveCapacity).
package amf

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nnwdaf"
)

// TestCapacityFromLoad pins the inversion: spec range 0..255
// (TS 38.413 §9.3.1.32) against the NWDAF load level 0..100
// (TS 23.288 §6.5), clamped.
func TestCapacityFromLoad(t *testing.T) {
	for _, tc := range []struct {
		load int
		want uint8
	}{
		{0, 255}, {-3, 255}, {100, 0}, {150, 0},
		{50, 127}, {20, 204}, {80, 51},
	} {
		if got := capacityFromLoad(tc.load); got != tc.want {
			t.Fatalf("capacityFromLoad(%d) = %d, want %d", tc.load, got, tc.want)
		}
	}
}

// fakeUpdater records applied capacities.
type fakeUpdater struct {
	mu      sync.Mutex
	applied []uint8
}

func (f *fakeUpdater) UpdateRelativeCapacity(v uint8) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, v)
	return 1, nil
}

func (f *fakeUpdater) got() []uint8 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint8(nil), f.applied...)
}

// TestCapacityPoller_DerivesFromFakeNWDAF — a real nnwdaf.Client
// against a fake NWDAF serving TS 29.520 GetAnalytics: the poller
// requests event-id=NF_LOAD & nf-type=AMF and applies the inverted
// load as capacity.
func TestCapacityPoller_DerivesFromFakeNWDAF(t *testing.T) {
	var gotQuery string
	nwdaf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nnwdaf-analyticsinfo/v1/analytics" {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"loadLevel":20,"confidence":90}`))
	}))
	defer nwdaf.Close()

	cli, err := nnwdaf.New(nnwdaf.Config{Endpoint: nwdaf.URL, RequestTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("nnwdaf.New: %v", err)
	}
	upd := &fakeUpdater{}
	p := newCapacityPoller(cli, upd, time.Hour /* one immediate poll only */, nil)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	deadline := time.Now().Add(3 * time.Second)
	for len(upd.got()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	applied := upd.got()
	if len(applied) == 0 {
		t.Fatal("poller never applied a capacity")
	}
	if applied[0] != 204 { // (100-20)*255/100
		t.Fatalf("applied capacity = %d, want 204", applied[0])
	}
	if !strings.Contains(gotQuery, "event-id=NF_LOAD") || !strings.Contains(gotQuery, "nf-type=AMF") {
		t.Fatalf("NWDAF query = %q, want event-id=NF_LOAD & nf-type=AMF (TS 29.520 §4.3.2.2)", gotQuery)
	}
}

// TestCapacityPoller_FailedPollLeavesCapacity — an unreachable NWDAF
// applies nothing; the last (configured) value stands.
func TestCapacityPoller_FailedPollLeavesCapacity(t *testing.T) {
	cli, err := nnwdaf.New(nnwdaf.Config{Endpoint: "http://127.0.0.1:1", RequestTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatalf("nnwdaf.New: %v", err)
	}
	upd := &fakeUpdater{}
	p := newCapacityPoller(cli, upd, time.Hour, nil)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	time.Sleep(400 * time.Millisecond)
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if len(upd.got()) != 0 {
		t.Fatalf("failed poll applied a capacity: %v", upd.got())
	}
}
