// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package saturation

import (
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"testing"
	"time"
)

// The heap source must report the ceiling the operator actually set.
// The production overlay sets GOMEMLIMIT on every NF precisely so this
// gauge has a real denominator; if it silently fell back to "unknown"
// the memory dimension would read 0% forever and an NF walking into an
// OOM kill would look idle right up to the restart.
func TestMemorySource_UsesGOMEMLIMIT(t *testing.T) {
	const limit = 512 << 20
	prev := debug.SetMemoryLimit(limit)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	s := NewMemorySource(0)
	got := s.Sample()
	if got.Capacity != limit {
		t.Fatalf("capacity = %v, want %v (GOMEMLIMIT)", got.Capacity, limit)
	}
	if got.Used <= 0 {
		t.Fatalf("used = %v, want a live heap reading", got.Used)
	}
	if got.Unit != "bytes" {
		t.Fatalf("unit = %q, want bytes", got.Unit)
	}
}

// With no limit set the runtime reports its "unlimited" sentinel. That
// must become Capacity 0 ("no known ceiling"), NOT a denominator of
// ~9.2e18 — which would render every NF permanently at 0.0000% and make
// the source worse than useless, because it would still look answered.
func TestMemorySource_NoLimitReportsNoCeiling(t *testing.T) {
	prev := debug.SetMemoryLimit(1<<63 - 1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	if got := NewMemorySource(0).Sample(); got.Capacity != 0 {
		t.Fatalf("capacity = %v, want 0 (unknown ceiling)", got.Capacity)
	}
}

// An explicit limit wins over GOMEMLIMIT, for an NF whose container
// limit and Go limit differ.
func TestMemorySource_ExplicitLimit(t *testing.T) {
	if got := NewMemorySource(1 << 30).Sample(); got.Capacity != 1<<30 {
		t.Fatalf("capacity = %v, want 1GiB", got.Capacity)
	}
}

func TestGCSource_ReportsFractionAgainstCeiling(t *testing.T) {
	s := NewGCSource()
	s.Sample() // establish the baseline
	debug.FreeOSMemory()
	got := s.Sample()
	if got.Capacity != gcCPUCeiling {
		t.Fatalf("capacity = %v, want %v", got.Capacity, gcCPUCeiling)
	}
	if got.Used < 0 || got.Used > 1 {
		t.Fatalf("used = %v, want a fraction in [0,1]", got.Used)
	}
}

// The FIRST sample has no predecessor to difference against. It must
// report 0, not the lifetime ratio: a freshly started, idle NF whose
// startup allocations dominate its total CPU reported 29.3% that way
// and TOOK THE BINDING LABEL while serving no traffic.
func TestGCSource_FirstSampleIsZeroNotLifetime(t *testing.T) {
	// Allocate hard enough that a lifetime ratio would be clearly
	// non-zero, then take the very first sample.
	for i := 0; i < 50; i++ {
		_ = make([]byte, 1<<20)
	}
	debug.FreeOSMemory()
	if got := NewGCSource().Sample(); got.Used != 0 {
		t.Fatalf("first sample used = %v, want 0 (no interval yet)", got.Used)
	}
}

// Successive samples with no work between them must report ~0, which is
// the property the lifetime form did not have.
func TestGCSource_IdleIntervalReportsNearZero(t *testing.T) {
	s := NewGCSource()
	debug.FreeOSMemory()
	s.Sample()
	time.Sleep(20 * time.Millisecond)
	if got := s.Sample(); got.Used > 0.5 {
		t.Fatalf("idle interval used = %v, want near 0", got.Used)
	}
}

func TestAddProcessSources_InstallsAllThree(t *testing.T) {
	reg := New("test")
	AddProcessSources(reg, 8000)
	want := map[string]bool{"goroutines": false, "heap": false, "gc-cpu": false}
	for _, s := range reg.Snapshot().Sources {
		if _, ok := want[s.Name]; ok {
			want[s.Name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("source %q missing from the process set", name)
		}
	}
}

// The middleware must move BOTH SBI gauges. A surface that publishes
// sbi-inflight but never feeds it is the failure mode this whole file
// exists to prevent: it reads "idle" for a reason that has nothing to
// do with load.
func TestNF_MiddlewareFeedsSBISources(t *testing.T) {
	nf := NewNF("test", 50*time.Millisecond)

	release := make(chan struct{})
	entered := make(chan struct{})
	h := nf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		time.Sleep(2 * time.Millisecond)
	}))

	go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))
	<-entered

	if got := sourceByName(t, nf.Reg, "sbi-inflight").Used; got != 1 {
		t.Fatalf("sbi-inflight during request = %v, want 1", got)
	}
	close(release)

	// Poll rather than sleep-and-hope: the handler goroutine has to run
	// its deferred observation before the gauges settle.
	deadline := time.Now().Add(2 * time.Second)
	for {
		inflight := sourceByName(t, nf.Reg, "sbi-inflight").Used
		lat := sourceByName(t, nf.Reg, "sbi-latency")
		if inflight == 0 && lat.Used > 0 {
			if lat.Capacity != 0.05 {
				t.Fatalf("sbi-latency capacity = %v, want the 50ms SLO", lat.Capacity)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("gauges did not settle: inflight=%v latency=%v", inflight, lat.Used)
		}
		time.Sleep(time.Millisecond)
	}
}

// A non-SBI NF must not publish SBI gauges at all. Publishing them
// unfed would rank the N3IWF and n2lb as the least loaded NFs in the
// core regardless of what they were doing.
func TestNewProcessNF_HasNoSBISources(t *testing.T) {
	reg := NewProcessNF("n2lb").Reg
	for _, s := range reg.Snapshot().Sources {
		if s.Name == "sbi-inflight" || s.Name == "sbi-latency" {
			t.Errorf("process-only NF published %q", s.Name)
		}
	}
	// goroutines, heap, container-memory, gc-cpu. container-memory
	// joined the set when a UPF was OOM-killed while its heap gauge --
	// which measures what the Go RUNTIME governs, not what the KERNEL
	// enforces -- read 6.2% and took the binding label. See cgroup.go.
	const wantProcessSources = 4
	if got := len(reg.Snapshot().Sources); got != wantProcessSources {
		t.Errorf("sources = %d, want the %d process sources", got, wantProcessSources)
	}
}

func sourceByName(t *testing.T, reg *Registry, name string) Sample {
	t.Helper()
	for _, s := range reg.Snapshot().Sources {
		if s.Name == name {
			return Sample{Used: s.Used, Capacity: s.Capacity, Queued: s.Queued, Unit: s.Unit}
		}
	}
	t.Fatalf("source %q not registered", name)
	return Sample{}
}
