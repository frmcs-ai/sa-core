// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// capacityFromSaturation is what actually steers the RAN, so its shape
// matters more than its exact values.
func TestCapacityFromSaturationShape(t *testing.T) {
	// Below the knee an AMF must advertise FULL capacity. Shading the
	// weight while there is real headroom only makes the set's load
	// lumpy for no benefit.
	for _, s := range []float64{0, 0.25, 0.5, 0.69, 0.70} {
		if got := capacityFromSaturation(s); got != 255 {
			t.Errorf("capacityFromSaturation(%v) = %d, want 255", s, got)
		}
	}
	// At and past capacity it floors -- but never to zero. Zero would
	// strand every UE whose GUTI this AMF minted and cause a reroute
	// storm at the worst possible moment.
	for _, s := range []float64{1.0, 1.5, 4.0} {
		got := capacityFromSaturation(s)
		if got != 16 {
			t.Errorf("capacityFromSaturation(%v) = %d, want floor 16", s, got)
		}
		if got == 0 {
			t.Errorf("capacityFromSaturation(%v) reached zero -- must keep a share", s)
		}
	}
	// Monotonically non-increasing through the shading band.
	prev := capacityFromSaturation(0.70)
	for s := 0.71; s < 1.0; s += 0.01 {
		got := capacityFromSaturation(s)
		if got > prev {
			t.Fatalf("capacity rose at saturation %.2f: %d -> %d", s, prev, got)
		}
		prev = got
	}
	// Midway should be meaningfully shaded, not a rounding wobble.
	if mid := capacityFromSaturation(0.85); mid > 200 || mid < 100 {
		t.Errorf("capacityFromSaturation(0.85) = %d, want a clearly reduced weight", mid)
	}
}

// fakeCapacityUpdater records what the poller advertises.
type fakeCapacityUpdater struct {
	mu   sync.Mutex
	vals []uint8
	err  error
}

func (f *fakeCapacityUpdater) UpdateRelativeCapacity(v uint8) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vals = append(f.vals, v)
	return 1, f.err
}

func (f *fakeCapacityUpdater) last() (uint8, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.vals) == 0 {
		return 0, false
	}
	return f.vals[len(f.vals)-1], true
}

func TestSaturationCapacityPollerAdvertisesFromBindingResource(t *testing.T) {
	reg := saturation.New("amf")
	// One healthy resource and one nearly exhausted: the poller must
	// steer on the WORST, not an average, or it would advertise full
	// capacity while the binding resource is about to fail.
	reg.AddFunc("idle", func() saturation.Sample {
		return saturation.Sample{Used: 1, Capacity: 100, Unit: "u"}
	})
	reg.AddFunc("udsf-pool", func() saturation.Sample {
		return saturation.Sample{Used: 98, Capacity: 100, Unit: "requests"}
	})

	dst := &fakeCapacityUpdater{}
	p := newSaturationCapacityPoller(reg, dst, 5*time.Millisecond, quietLog())
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = p.Stop(context.Background()) })

	deadline := time.After(2 * time.Second)
	for {
		if v, ok := dst.last(); ok {
			// 0.98 is inside the shading band, not yet at the floor, so
			// the weight must be heavily reduced but above the 16 floor.
			// The point of the assertion is that the poller steered on
			// udsf-pool (0.98) and not on the idle source (0.01) — had
			// it averaged, it would have advertised the full 255.
			if v >= 255 {
				t.Fatalf("advertised capacity = %d — poller ignored the binding resource", v)
			}
			if v <= 16 || v > 64 {
				t.Fatalf("advertised capacity = %d, want heavily shaded but above the floor", v)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("poller never advertised a capacity")
		case <-time.After(2 * time.Millisecond):
		}
	}
}

// Past capacity the weight must reach the floor exactly, and never zero.
func TestSaturationCapacityPollerFloorsWhenOverCapacity(t *testing.T) {
	reg := saturation.New("amf")
	reg.AddFunc("udsf-pool", func() saturation.Sample {
		return saturation.Sample{Used: 140, Capacity: 100, Unit: "requests"}
	})
	dst := &fakeCapacityUpdater{}
	p := newSaturationCapacityPoller(reg, dst, 3*time.Millisecond, quietLog())
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = p.Stop(context.Background()) })

	deadline := time.After(2 * time.Second)
	for {
		if v, ok := dst.last(); ok {
			if v != 16 {
				t.Fatalf("advertised capacity = %d at 1.4 saturation, want floor 16", v)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("poller never advertised a capacity")
		case <-time.After(2 * time.Millisecond):
		}
	}
}

func TestSaturationCapacityPollerSurvivesUpdateError(t *testing.T) {
	reg := saturation.New("amf")
	reg.AddFunc("x", func() saturation.Sample {
		return saturation.Sample{Used: 5, Capacity: 10}
	})
	dst := &fakeCapacityUpdater{err: context.DeadlineExceeded}
	p := newSaturationCapacityPoller(reg, dst, 3*time.Millisecond, quietLog())
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	// A failing broadcast must not stop the loop -- the next tick has
	// to keep trying, or one transient error freezes the weight.
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	dst.mu.Lock()
	n := len(dst.vals)
	dst.mu.Unlock()
	if n < 2 {
		t.Fatalf("poller ticked %d times through errors, want it to keep going", n)
	}
}

// Stop must be idempotent and must not deadlock -- lifecycle managers
// call it on shutdown paths that can overlap.
func TestSaturationCapacityPollerStopIsIdempotent(t *testing.T) {
	reg := saturation.New("amf")
	p := newSaturationCapacityPoller(reg, &fakeCapacityUpdater{}, time.Hour, quietLog())
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = p.Stop(context.Background())
		_ = p.Stop(context.Background())
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop deadlocked")
	}
}

// The AMF's own source set must be registered and must not claim a
// bogus ceiling for the unbounded dispatch counter.
func TestNewAMFSaturationSources(t *testing.T) {
	s := newAMFSaturation()
	s.addNGAPAssociations(func() int { return 12 }, ngapAssociationCeiling)

	rep := s.reg.Snapshot()
	names := map[string]saturation.SourceReport{}
	for _, sr := range rep.Sources {
		names[sr.Name] = sr
	}
	for _, want := range []string{"nas-dispatch", "gmm-latency", "goroutines", "ngap-associations"} {
		if _, ok := names[want]; !ok {
			t.Errorf("source %q not registered", want)
		}
	}
	// nas-dispatch is deliberately unbounded: the AMF does not
	// admission-control NAS, so claiming a ceiling would invent one.
	if names["nas-dispatch"].Bounded {
		t.Error("nas-dispatch reports a ceiling the AMF does not actually enforce")
	}
	if got := names["ngap-associations"].Used; got != 12 {
		t.Errorf("ngap-associations used = %v, want 12", got)
	}
	if !names["goroutines"].Bounded {
		t.Error("goroutines must be bounded so the 10k thread cap is visible")
	}
}

// The observer hook shape the AMF installs on the NGAP server: begin on
// entry, end + record latency on exit.
func TestDispatchObserverBracketsWork(t *testing.T) {
	s := newAMFSaturation()
	observe := func() func() {
		start := time.Now()
		end := s.dispatch.Begin()
		return func() {
			end()
			s.gmmLatency.ObserveSince(start)
		}
	}

	inFlightSeen := false
	func() {
		defer observe()()
		if s.dispatch.Sample().Used == 1 {
			inFlightSeen = true
		}
	}()
	if !inFlightSeen {
		t.Error("in-flight depth not visible while work was in progress")
	}
	if got := s.dispatch.Sample().Used; got != 0 {
		t.Errorf("in-flight = %v after completion, want 0", got)
	}
	if s.gmmLatency.Quantile() <= 0 {
		t.Error("no latency recorded")
	}
}
