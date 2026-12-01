// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package hubble

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

func TestAggregate(t *testing.T) {
	// AMF: 600 flows, 60 dropped. SMF: 200 flows, 0 dropped.
	var flows []Flow
	for i := 0; i < 600; i++ {
		v := VerdictForwarded
		if i < 60 {
			v = VerdictDropped
		}
		flows = append(flows, Flow{NFType: "AMF", Verdict: v})
	}
	for i := 0; i < 200; i++ {
		flows = append(flows, Flow{NFType: "SMF", Verdict: VerdictForwarded})
	}
	flows = append(flows, Flow{NFType: "", Verdict: VerdictForwarded}) // ignored

	got := map[string]telemetry.LoadSample{}
	for _, s := range Aggregate(flows, 1000, time.Unix(1, 0).UTC()) {
		got[s.NFType] = s
	}
	if len(got) != 2 {
		t.Fatalf("aggregated %d NFs, want 2 (empty NFType ignored)", len(got))
	}
	// AMF: 600/1000 = 60% load, 60/600 = 0.1 drop.
	if got["AMF"].LoadLevel != 60 {
		t.Errorf("AMF load = %d, want 60", got["AMF"].LoadLevel)
	}
	if got["AMF"].DropRate < 0.099 || got["AMF"].DropRate > 0.101 {
		t.Errorf("AMF dropRate = %v, want ~0.1", got["AMF"].DropRate)
	}
	// SMF: 200/1000 = 20% load, 0 drops.
	if got["SMF"].LoadLevel != 20 || got["SMF"].DropRate != 0 {
		t.Errorf("SMF sample wrong: %+v", got["SMF"])
	}
}

func TestAggregate_LoadClampedTo100(t *testing.T) {
	var flows []Flow
	for i := 0; i < 5000; i++ {
		flows = append(flows, Flow{NFType: "UPF", Verdict: VerdictForwarded})
	}
	got := Aggregate(flows, 1000, time.Unix(1, 0).UTC())
	if len(got) != 1 || got[0].LoadLevel != 100 {
		t.Errorf("expected load clamped to 100, got %+v", got)
	}
}

// fakeSource emits a fixed batch then closes.
type fakeSource struct{ flows []Flow }

func (f *fakeSource) Observe(_ context.Context) (<-chan Flow, error) {
	ch := make(chan Flow, len(f.flows))
	for _, fl := range f.flows {
		ch <- fl
	}
	close(ch)
	return ch, nil
}

type recSink struct {
	mu  sync.Mutex
	got []telemetry.LoadSample
}

func (r *recSink) Submit(_ context.Context, s telemetry.LoadSample) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, s)
	return nil
}

// TestAggregator_Run flushes on stream close: a fake Hubble source of
// 300 AMF flows (30 dropped) → one LoadSample to the sink.
func TestAggregator_Run(t *testing.T) {
	var flows []Flow
	for i := 0; i < 300; i++ {
		v := VerdictForwarded
		if i < 30 {
			v = VerdictDropped
		}
		flows = append(flows, Flow{NFType: "AMF", Verdict: v})
	}
	sink := &recSink{}
	agg := &Aggregator{
		Source:           &fakeSource{flows: flows},
		Sink:             sink,
		Window:           time.Hour, // don't tick; flush on close
		FlowsForFullLoad: 1000,
		Now:              func() time.Time { return time.Unix(2, 0).UTC() },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := agg.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.got) != 1 {
		t.Fatalf("sink got %d samples, want 1", len(sink.got))
	}
	s := sink.got[0]
	if s.NFType != "AMF" || s.LoadLevel != 30 {
		t.Errorf("sample = %+v, want AMF load 30", s)
	}
	if s.DropRate < 0.099 || s.DropRate > 0.101 {
		t.Errorf("dropRate = %v, want ~0.1", s.DropRate)
	}
}

func TestAggregator_Validation(t *testing.T) {
	if err := (&Aggregator{}).Run(context.Background()); err == nil {
		t.Error("expected error with no Source/Sink")
	}
}
