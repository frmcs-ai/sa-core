// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package autoscale

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/prometheus/client_golang/prometheus"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeActuator records scale calls.
type fakeActuator struct {
	mu       sync.Mutex
	replicas int
	scaled   []int
	scaleErr error
	readErr  error
}

func (f *fakeActuator) Replicas(context.Context, string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return 0, f.readErr
	}
	return f.replicas, nil
}

func (f *fakeActuator) Scale(_ context.Context, _ string, to int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.scaleErr != nil {
		return f.scaleErr
	}
	f.scaled = append(f.scaled, to)
	f.replicas = to
	return nil
}

func (f *fakeActuator) calls() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.scaled...)
}

// satAt builds a registry pinned at one saturation value.
func satAt(value float64, binding string, queued float64) *saturation.Registry {
	r := saturation.New("amf")
	r.AddFunc(binding, func() saturation.Sample {
		return saturation.Sample{Used: value * 100, Capacity: 100, Queued: queued, Unit: "u"}
	})
	return r
}

func newTestController(t *testing.T, mode Mode, act Actuator, sat *saturation.Registry) *Controller {
	t.Helper()
	p := AMFPolicy(3, 8)
	p.SustainWindow = 60 * time.Second
	c, err := New(Config{
		Policy: p, Mode: mode, Interval: time.Hour, // ticked manually
		Sat: sat, Act: act,
		Report: NewReporter(prometheus.NewRegistry(), quiet()),
		Log:    quiet(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// Advisory is the default and must NEVER mutate anything, however
// loudly the metric argues.
func TestAdvisoryModeNeverScales(t *testing.T) {
	act := &fakeActuator{replicas: 3}
	c := newTestController(t, ModeAdvisory, act, satAt(0.95, "nas-dispatch", 0))

	now := t0
	for i := 0; i < 8; i++ {
		c.tick(now)
		now = now.Add(15 * time.Second)
	}
	if got := act.calls(); len(got) != 0 {
		t.Fatalf("advisory mode scaled: %v", got)
	}
	// But it must still RECOMMEND, or advisory mode is worthless.
	last := c.cfg.Report.Last()
	if last.Direction != DirUp || last.To <= last.From {
		t.Fatalf("advisory mode produced no recommendation: %+v", last)
	}
}

func TestEnforceModeScales(t *testing.T) {
	act := &fakeActuator{replicas: 3}
	c := newTestController(t, ModeEnforce, act, satAt(0.95, "nas-dispatch", 0))

	now := t0
	for i := 0; i < 8; i++ {
		c.tick(now)
		now = now.Add(15 * time.Second)
	}
	calls := act.calls()
	if len(calls) == 0 {
		t.Fatal("enforce mode never scaled")
	}
	if calls[0] != 5 {
		t.Fatalf("first scale = %d, want 5 (3 + StepUp 2)", calls[0])
	}
	// The cooldown must stop it running away in the same burst.
	if len(calls) > 1 {
		t.Fatalf("scaled %d times inside one cooldown: %v", len(calls), calls)
	}
}

// A failed actuation must not start a cooldown, or the governor goes
// quiet for minutes while nothing has actually changed.
func TestFailedScaleDoesNotStartCooldown(t *testing.T) {
	act := &fakeActuator{replicas: 3, scaleErr: errors.New("apiserver said no")}
	c := newTestController(t, ModeEnforce, act, satAt(0.95, "nas-dispatch", 0))

	now := t0
	for i := 0; i < 8; i++ {
		c.tick(now)
		now = now.Add(15 * time.Second)
	}
	// Governor must still be willing to act, not sitting in a cooldown
	// it never earned.
	if _, in := c.gov.inCooldown(now); in {
		t.Fatal("a failed scale started a cooldown")
	}
}

// If the replica count cannot be read, the evaluation must be skipped
// rather than run against a fabricated zero — which would look like a
// fleet of nothing and argue for a large scale-up.
func TestUnreadableReplicaCountSkipsEvaluation(t *testing.T) {
	act := &fakeActuator{readErr: errors.New("no such deployment")}
	c := newTestController(t, ModeEnforce, act, satAt(0.99, "nas-dispatch", 0))

	now := t0
	for i := 0; i < 8; i++ {
		c.tick(now)
		now = now.Add(15 * time.Second)
	}
	if got := act.calls(); len(got) != 0 {
		t.Fatalf("scaled despite an unreadable replica count: %v", got)
	}
	if last := c.cfg.Report.Last(); last.Target != "" {
		t.Fatalf("recorded a decision from unreadable state: %+v", last)
	}
}

func TestRejectsBadConfig(t *testing.T) {
	good := AMFPolicy(3, 8)
	for name, cfg := range map[string]Config{
		"no registry":  {Policy: good, Act: &fakeActuator{}},
		"no actuator":  {Policy: good, Sat: saturation.New("amf")},
		"unknown mode": {Policy: good, Sat: saturation.New("amf"), Act: &fakeActuator{}, Mode: "yolo"},
		"bad policy": {Policy: Policy{Target: "x", Min: 5, Max: 2},
			Sat: saturation.New("amf"), Act: &fakeActuator{}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New accepted an invalid config", name)
		}
	}
}

func TestControllerStopIsIdempotent(t *testing.T) {
	c := newTestController(t, ModeAdvisory, &fakeActuator{replicas: 3}, satAt(0.5, "nas-dispatch", 0))
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Stop(context.Background())
		_ = c.Stop(context.Background())
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop deadlocked")
	}
}

func TestHandlerShowsPolicyAndLastDecision(t *testing.T) {
	act := &fakeActuator{replicas: 3}
	c := newTestController(t, ModeAdvisory, act, satAt(0.97, "udsf-pool", 30))
	now := t0
	for i := 0; i < 8; i++ {
		c.tick(now)
		now = now.Add(15 * time.Second)
	}
	h := Handler(c)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/autoscale", nil))
	body := rec.Body.String()
	for _, want := range []string{"advisory", "hard ceiling 64", "udsf-pool", "refused"} {
		if !strings.Contains(body, want) {
			t.Errorf("text view missing %q:\n%s", want, body)
		}
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/autoscale?format=json", nil)
	h.ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), `"refused"`) {
		t.Fatalf("json view missing the refusal:\n%s", rec.Body.String())
	}
}

// The refusal counter is the metric that turns "nothing happened" into
// "capacity is short and replicas won't fix it".
func TestReporterCountsRefusals(t *testing.T) {
	reg := prometheus.NewRegistry()
	rep := NewReporter(reg, quiet())
	rep.Report(Decision{
		Target: "amf", Direction: DirHold, Binding: "udsf-pool",
		Refused: &Refusal{Wanted: DirUp, Why: "shared pool", Hard: false},
	}, ModeAdvisory)

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	var found bool
	for _, mf := range mfs {
		if mf.GetName() == "mmt_autoscale_refusals_total" {
			found = true
		}
	}
	if !found {
		t.Fatal("refusal counter not exported")
	}
}
