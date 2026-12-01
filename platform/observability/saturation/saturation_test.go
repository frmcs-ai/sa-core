// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package saturation

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func fixed(name string, used, capacity, queued float64) Source {
	return SourceFunc{SourceName: name, Fn: func() Sample {
		return Sample{Used: used, Capacity: capacity, Queued: queued, Unit: "u"}
	}}
}

// The core promise of the package: the NF score is the MAX, and it is
// attributed by name. Averaging would report 0.35 for this NF and hide
// that one resource is effectively full.
func TestSnapshotBindsOnWorstSource(t *testing.T) {
	r := New("amf")
	r.Add(fixed("idle-thing", 1, 100, 0))
	r.Add(fixed("udsf-pool", 95, 100, 12))
	r.Add(fixed("middling", 40, 100, 0))

	rep := r.Snapshot()
	if rep.Binding != "udsf-pool" {
		t.Fatalf("binding = %q, want udsf-pool", rep.Binding)
	}
	if rep.Saturation < 0.94 || rep.Saturation > 0.96 {
		t.Fatalf("saturation = %.3f, want ~0.95", rep.Saturation)
	}
	if rep.Level != LevelSaturated {
		t.Fatalf("level = %q, want saturated", rep.Level)
	}
	if rep.TotalQueued != 12 {
		t.Fatalf("totalQueued = %v, want 12", rep.TotalQueued)
	}
	// Worst-first ordering: the operator view must lead with the cause.
	if rep.Sources[0].Name != "udsf-pool" {
		t.Fatalf("sources[0] = %q, want udsf-pool first", rep.Sources[0].Name)
	}
}

// An unbounded resource must not contribute a fake 0 utilisation, and
// must not be able to become the binding source — "we don't know this
// one's limit" is different from "this one is idle".
func TestUnboundedSourceNeverBinds(t *testing.T) {
	r := New("smf")
	r.Add(fixed("unbounded", 9_000_000, 0, 5))
	r.Add(fixed("small-but-known", 3, 10, 0))

	rep := r.Snapshot()
	if rep.Binding != "small-but-known" {
		t.Fatalf("binding = %q, want small-but-known", rep.Binding)
	}
	if rep.Saturation != 0.3 {
		t.Fatalf("saturation = %v, want 0.3", rep.Saturation)
	}
	for _, s := range rep.Sources {
		if s.Name == "unbounded" {
			if s.Bounded {
				t.Error("unbounded source reported Bounded=true")
			}
			if s.Utilization != 0 {
				t.Errorf("unbounded utilization = %v, want 0", s.Utilization)
			}
		}
	}
	// Queued still counts: it is the only thing an unbounded resource
	// can honestly tell us.
	if rep.TotalQueued != 5 {
		t.Fatalf("totalQueued = %v, want 5", rep.TotalQueued)
	}
}

// With nothing bounded the NF must say so rather than report a
// confident 0.00 / ok, which would read as "healthy" when the truth is
// "this NF cannot tell you how close to its limit it is".
func TestNoBoundedSourceIsReportedAsUnknown(t *testing.T) {
	r := New("nrf")
	r.Add(fixed("mystery", 500, 0, 0))
	rep := r.Snapshot()
	if rep.Binding != "" {
		t.Fatalf("binding = %q, want empty", rep.Binding)
	}
	if txt := rep.Text(); !strings.Contains(txt, "no bounded resource") {
		t.Fatalf("text view does not flag the unknown case:\n%s", txt)
	}
}

// Over-capacity must not be clamped: 1.4 is materially worse than 1.0
// and an autoscaler reading a clamped value cannot tell how far behind
// it is.
func TestOverCapacityIsNotClamped(t *testing.T) {
	s := Sample{Used: 140, Capacity: 100}
	if got := s.Utilization(); got != 1.4 {
		t.Fatalf("utilization = %v, want 1.4", got)
	}
}

func TestLevelBands(t *testing.T) {
	for _, tc := range []struct {
		u    float64
		want Level
	}{
		{0, LevelOK}, {0.69, LevelOK},
		{0.70, LevelWatch}, {0.84, LevelWatch},
		{0.85, LevelHot}, {0.94, LevelHot},
		{0.95, LevelSaturated}, {2.0, LevelSaturated},
	} {
		if got := LevelFor(tc.u); got != tc.want {
			t.Errorf("LevelFor(%v) = %q, want %q", tc.u, got, tc.want)
		}
	}
}

func TestRegistryAddReplacesAndKeepsOrder(t *testing.T) {
	r := New("amf")
	r.Add(fixed("a", 1, 10, 0))
	r.Add(fixed("b", 2, 10, 0))
	r.Add(fixed("a", 9, 10, 0)) // replace, must not duplicate or move

	rep := r.Snapshot()
	if len(rep.Sources) != 2 {
		t.Fatalf("got %d sources, want 2", len(rep.Sources))
	}
	if rep.Binding != "a" || rep.Saturation != 0.9 {
		t.Fatalf("replacement not applied: binding=%q sat=%v", rep.Binding, rep.Saturation)
	}
	r.Remove("a")
	if rep2 := r.Snapshot(); len(rep2.Sources) != 1 || rep2.Sources[0].Name != "b" {
		t.Fatalf("Remove did not drop the source: %+v", rep2.Sources)
	}
}

// The double-release guard matters: a deferred end that also runs on a
// retry path would drive the gauge negative and make a busy NF report
// as permanently idle — worse than no metric at all.
func TestConcurrencyDoubleReleaseIsSafe(t *testing.T) {
	c := NewConcurrencySource("dispatch", "requests", 10)
	end := c.Begin()
	end()
	end()
	end()
	if got := c.Sample().Used; got != 0 {
		t.Fatalf("used = %v after repeated release, want 0", got)
	}
	if got := c.Peak(); got != 1 {
		t.Fatalf("peak = %v, want 1", got)
	}
}

func TestConcurrencyUnderLoad(t *testing.T) {
	c := NewConcurrencySource("dispatch", "requests", 100)
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done := c.Begin()
			time.Sleep(time.Millisecond)
			done()
		}()
	}
	wg.Wait()
	if got := c.Sample().Used; got != 0 {
		t.Fatalf("used = %v after all work finished, want 0", got)
	}
	if c.Peak() < 2 {
		t.Fatalf("peak = %v, want concurrency to have been observed", c.Peak())
	}
}

func TestQueueSource(t *testing.T) {
	depth := 7
	s := NewQueueSource("inbox", func() int { return depth }, 32)
	smp := s.Sample()
	if smp.Used != 7 || smp.Queued != 7 || smp.Capacity != 32 {
		t.Fatalf("sample = %+v", smp)
	}
	if got := smp.Utilization(); got < 0.218 || got > 0.219 {
		t.Fatalf("utilization = %v, want ~0.219", got)
	}
}

// The pool source is the one that would have named the 10K-rung defect.
// Drive a real client through a real server and assert it observes the
// request and records a connection acquire.
func TestPoolSourceObservesRealRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := NewPoolSource("udsf-pool", 4)
	cli := &http.Client{Transport: p.Instrument(http.DefaultTransport)}

	for i := 0; i < 3; i++ {
		resp, err := cli.Get(srv.URL)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		resp.Body.Close()
	}

	if p.Acquires() < 3 {
		t.Errorf("acquires = %d, want >= 3", p.Acquires())
	}
	// Requests 2 and 3 should reuse the connection from request 1. A
	// zero reuse count here is the exact signature of the original bug.
	if p.IdleHits() < 1 {
		t.Errorf("idleHits = %d, want >= 1 (connections are not being reused)", p.IdleHits())
	}
	smp := p.Sample()
	if smp.Capacity != 4 {
		t.Errorf("capacity = %v, want 4", smp.Capacity)
	}
	if smp.Used != 0 || smp.Queued != 0 {
		t.Errorf("after completion used=%v queued=%v, want 0/0", smp.Used, smp.Queued)
	}
	if p.WaitSeconds() < 0 {
		t.Errorf("waitSeconds = %v, want >= 0", p.WaitSeconds())
	}
}

func TestLatencySourceAgainstSLO(t *testing.T) {
	l := NewLatencySource("gmm-dispatch", 100*time.Millisecond, 0.99, 128)
	// No observations yet: no traffic is not saturation.
	if got := l.Sample().Utilization(); got != 0 {
		t.Fatalf("empty utilization = %v, want 0", got)
	}
	for i := 0; i < 100; i++ {
		l.Observe(10 * time.Millisecond)
	}
	if got := l.Sample().Utilization(); got < 0.09 || got > 0.11 {
		t.Fatalf("utilization = %v, want ~0.1", got)
	}
	// Push the tail past budget.
	for i := 0; i < 100; i++ {
		l.Observe(200 * time.Millisecond)
	}
	if got := l.Sample().Utilization(); got <= 1.0 {
		t.Fatalf("utilization = %v, want > 1 once p99 exceeds the SLO", got)
	}
}

func TestGoroutineSource(t *testing.T) {
	s := NewGoroutineSource(10000)
	smp := s.Sample()
	if smp.Used <= 0 || smp.Capacity != 10000 {
		t.Fatalf("sample = %+v", smp)
	}
}

func TestCollectorExposesBindingLabel(t *testing.T) {
	r := New("amf")
	r.Add(fixed("udsf-pool", 90, 100, 4))
	r.Add(fixed("unbounded", 5, 0, 0))

	reg := prometheus.NewRegistry()
	reg.MustRegister(NewCollector(r))

	got, err := testutil.GatherAndLint(reg)
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, p := range got {
		t.Errorf("lint: %s: %s", p.Metric, p.Text)
	}

	if n := testutil.CollectAndCount(NewCollector(r), "mmt_nf_saturation_ratio"); n != 1 {
		t.Fatalf("saturation_ratio series = %d, want 1", n)
	}
	// Unbounded resources must not emit a utilisation series at all,
	// or dashboards that average will read them as idle.
	if n := testutil.CollectAndCount(NewCollector(r), "mmt_nf_resource_utilization_ratio"); n != 1 {
		t.Fatalf("utilization series = %d, want 1 (only the bounded resource)", n)
	}

	expected := `
# HELP mmt_nf_saturation_ratio Highest utilisation across the NF's bounded resources: 1.0 means the binding resource is at capacity.
# TYPE mmt_nf_saturation_ratio gauge
mmt_nf_saturation_ratio{binding="udsf-pool",nf="amf"} 0.9
`
	if err := testutil.CollectAndCompare(NewCollector(r), strings.NewReader(expected),
		"mmt_nf_saturation_ratio"); err != nil {
		t.Error(err)
	}
}

func TestHandlerTextAndJSON(t *testing.T) {
	r := New("amf")
	r.Add(fixed("udsf-pool", 90, 100, 4))
	h := Handler(r)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/saturation", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "udsf-pool") || !strings.Contains(body, "binding") {
		t.Fatalf("text view missing diagnosis:\n%s", body)
	}
	if !strings.Contains(body, "*") {
		t.Fatalf("text view does not mark the binding row:\n%s", body)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saturation", nil)
	req.Header.Set("Accept", "application/json")
	h.ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), `"binding": "udsf-pool"`) {
		t.Fatalf("json view missing binding:\n%s", rec.Body.String())
	}
}

// Snapshot is called from the scrape path while the hot path is
// registering and sampling; it must not race.
func TestRegistryConcurrentUse(t *testing.T) {
	r := New("amf")
	c := NewConcurrencySource("dispatch", "req", 50)
	r.Add(c)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					done := c.Begin()
					_ = r.Snapshot()
					done()
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			r.AddFunc("churn", func() Sample { return Sample{Used: 1, Capacity: 2} })
			r.Remove("churn")
		}
	}()
	time.Sleep(60 * time.Millisecond)
	close(stop)
	wg.Wait()
}
