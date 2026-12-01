// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package advisor

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/autoscale"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

var base = time.Date(2026, 8, 15, 7, 0, 0, 0, time.UTC)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func mv(id string, offset time.Duration, dur time.Duration, devices int) Movement {
	return Movement{
		ID: id, Area: "western", Devices: devices,
		From: base.Add(offset), Until: base.Add(offset + dur),
	}
}

func tt(t *testing.T, ms ...Movement) *Timetable {
	t.Helper()
	x, err := NewTimetable(ms)
	if err != nil {
		t.Fatalf("NewTimetable: %v", err)
	}
	return x
}

func gov(t *testing.T, min, max int) *autoscale.Governor {
	t.Helper()
	p := autoscale.AMFPolicy(min, max)
	p.SustainWindow = 60 * time.Second
	g, err := autoscale.NewGovernor(p)
	if err != nil {
		t.Fatalf("NewGovernor: %v", err)
	}
	return g
}

// ---------------------------------------------------------------------
// Timetable
// ---------------------------------------------------------------------

// Concurrency is what matters, not the total. Services spread across an
// hour must not be charged as if they arrived together.
func TestPeakIsConcurrentNotTotal(t *testing.T) {
	spread := tt(t,
		mv("A", 0, 10*time.Minute, 100),
		mv("B", 30*time.Minute, 10*time.Minute, 100),
		mv("C", 60*time.Minute, 10*time.Minute, 100),
	)
	peak, _ := spread.PeakDevices(base, base.Add(90*time.Minute), "")
	if peak != 100 {
		t.Errorf("spread peak = %d, want 100 (they never overlap)", peak)
	}

	together := tt(t,
		mv("A", 0, 10*time.Minute, 100),
		mv("B", time.Minute, 10*time.Minute, 100),
		mv("C", 2*time.Minute, 10*time.Minute, 100),
	)
	peak, contributing := together.PeakDevices(base, base.Add(90*time.Minute), "")
	if peak != 300 {
		t.Errorf("overlapping peak = %d, want 300", peak)
	}
	if len(contributing) != 3 {
		t.Errorf("contributing = %d movements, want 3", len(contributing))
	}
}

func TestTimetableFiltersByArea(t *testing.T) {
	x := tt(t,
		Movement{ID: "W", Area: "western", Devices: 50, From: base, Until: base.Add(time.Hour)},
		Movement{ID: "E", Area: "eastern", Devices: 70, From: base, Until: base.Add(time.Hour)},
	)
	if peak, _ := x.PeakDevices(base, base.Add(time.Hour), "western"); peak != 50 {
		t.Errorf("western peak = %d, want 50", peak)
	}
	// Case-insensitive: operator exports are inconsistent about it.
	if peak, _ := x.PeakDevices(base, base.Add(time.Hour), "WESTERN"); peak != 50 {
		t.Errorf("case-insensitive area match failed: %d", peak)
	}
	if peak, _ := x.PeakDevices(base, base.Add(time.Hour), ""); peak != 120 {
		t.Errorf("unscoped peak = %d, want 120", peak)
	}
}

// A malformed row must fail loudly. Silently dropping it would
// under-predict, which is the one failure direction that hurts.
func TestTimetableRejectsBadRows(t *testing.T) {
	if _, err := NewTimetable([]Movement{{ID: "x", Devices: 0, From: base, Until: base.Add(time.Hour)}}); err == nil {
		t.Error("zero-device movement accepted")
	}
	if _, err := NewTimetable([]Movement{{ID: "y", Devices: 5, From: base, Until: base}}); err == nil {
		t.Error("zero-length movement accepted")
	}
}

func TestLoadTimetableJSON(t *testing.T) {
	js := `[{"id":"IC101","area":"western","devices":40,
	         "from":"2026-08-15T07:10:00Z","until":"2026-08-15T07:40:00Z"}]`
	x, err := LoadTimetable(strings.NewReader(js))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if x.Len() != 1 {
		t.Fatalf("len = %d, want 1", x.Len())
	}
}

// ---------------------------------------------------------------------
// Forecast
// ---------------------------------------------------------------------

// The attach BURST usually binds, not the steady context count — a
// consist attaching in 30s is far sharper than the contexts it settles
// into. The forecast must say which term drove the answer.
func TestForecastBurstBindsOverContexts(t *testing.T) {
	// 6,000 devices: trivial as contexts (100k/replica), but 200/s of
	// attach against 100/s per replica.
	x := tt(t, mv("IC101", 10*time.Minute, 20*time.Minute, 6000))
	f := Predict(x, DefaultCapacityModel(), "", base, 8*time.Minute, 15*time.Minute)

	if f.PeakDevices != 6000 {
		t.Fatalf("peak = %d, want 6000", f.PeakDevices)
	}
	if f.Driver != "burst" {
		t.Errorf("driver = %q, want burst (contexts %d, burst %d)",
			f.Driver, f.ReplicasForContexts, f.ReplicasForBurst)
	}
	if f.ReplicasForContexts != 1 {
		t.Errorf("contexts replicas = %d, want 1", f.ReplicasForContexts)
	}
	// 6000/30s = 200/s -> 2 replicas, x1.2 headroom -> 3.
	if f.Replicas != 3 {
		t.Errorf("replicas = %d, want 3", f.Replicas)
	}
}

// The lead window must be looked at, not the present. A movement
// happening NOW is already the reactive loop's problem.
func TestForecastLooksAtTheLeadWindowNotNow(t *testing.T) {
	// Movement is over before the lead window opens.
	x := tt(t, mv("early", 0, 2*time.Minute, 9000))
	f := Predict(x, DefaultCapacityModel(), "", base, 8*time.Minute, 15*time.Minute)
	if f.PeakDevices != 0 {
		t.Fatalf("peak = %d, want 0 — that movement is already past", f.PeakDevices)
	}
	if f.Replicas != 0 {
		t.Fatalf("replicas = %d, want 0", f.Replicas)
	}
}

func TestForecastEmptyTimetable(t *testing.T) {
	f := Predict(nil, DefaultCapacityModel(), "", base, 8*time.Minute, 15*time.Minute)
	if f.Replicas != 0 || f.PeakDevices != 0 {
		t.Fatalf("nil timetable produced a forecast: %+v", f)
	}
	if !strings.Contains(f.Summary(), "no scheduled movements") {
		t.Errorf("summary = %q", f.Summary())
	}
}

// ---------------------------------------------------------------------
// Advisor -> Governor, and the safety envelope
// ---------------------------------------------------------------------

func newAdvisor(t *testing.T, x *Timetable, g *autoscale.Governor, n Narrator) *Advisor {
	t.Helper()
	a, err := New(Config{
		Target: "amf", Lead: 8 * time.Minute, Horizon: 15 * time.Minute,
		Model: DefaultCapacityModel(), Gov: g, Narrate: n, Log: quiet(),
	}, x)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

// The headline: a scheduled peak pre-warms the fleet BEFORE the load
// lands, without waiting for sustained saturation.
func TestPreWarmRaisesFloorAheadOfLoad(t *testing.T) {
	g := gov(t, 3, 12)
	a := newAdvisor(t, tt(t, mv("IC101", 10*time.Minute, 20*time.Minute, 24000)), g, nil)

	adv := a.Tick(context.Background(), base)
	if adv.GrantedFloor < 4 {
		t.Fatalf("granted floor = %d, want a raise above the policy min of 3 (%s)",
			adv.GrantedFloor, adv.Forecast.Summary())
	}

	// The governor must now scale UP to the floor with NO saturation
	// evidence at all — that is the entire point of predicting.
	g.Observe(saturation.Report{Saturation: 0.05, Binding: "nas-dispatch"}, base)
	d := g.Evaluate(3, base)
	if d.Direction != autoscale.DirUp {
		t.Fatalf("no pre-warm scale-up: %s (%s)", d.Direction, d.Reason)
	}
	if d.To < 4 {
		t.Fatalf("scaled to %d, want the floor", d.To)
	}
	if !strings.Contains(d.Reason, "pre-warm") || !strings.Contains(d.Reason, "timetable") {
		t.Errorf("reason does not attribute the pre-warm: %q", d.Reason)
	}
}

// THE SAFETY ENVELOPE. A forecast asking for more than policy allows
// must be clamped, not obeyed — and the clamp must be visible.
func TestProposalCannotExceedPolicyBounds(t *testing.T) {
	g := gov(t, 3, 6) // Max 6
	a := newAdvisor(t, tt(t, mv("huge", 10*time.Minute, 20*time.Minute, 500000)), g, nil)

	adv := a.Tick(context.Background(), base)
	if adv.GrantedFloor > 6 {
		t.Fatalf("granted %d, above Max of 6", adv.GrantedFloor)
	}
	if !adv.Clamped {
		t.Error("clamp not reported — a silently-trimmed pre-warm looks like a working one")
	}
	if adv.Forecast.Replicas <= 6 {
		t.Fatalf("test is not exercising the clamp: forecast wanted %d", adv.Forecast.Replicas)
	}
}

// A proposal must never exceed the protocol hard bound either.
func TestProposalCannotExceedHardBound(t *testing.T) {
	g := gov(t, 3, autoscale.AMFSetPointerLimit)
	a := newAdvisor(t, tt(t, mv("vast", 10*time.Minute, 20*time.Minute, 5_000_000)), g, nil)

	adv := a.Tick(context.Background(), base)
	if adv.GrantedFloor > autoscale.AMFSetPointerLimit {
		t.Fatalf("granted %d, above the %d-pointer limit",
			adv.GrantedFloor, autoscale.AMFSetPointerLimit)
	}
}

// A prediction must never SHRINK the fleet — it can only add.
func TestProposalCannotLowerTheFloor(t *testing.T) {
	g := gov(t, 5, 12)
	// Forecast implies 1 replica; the policy floor of 5 must win.
	a := newAdvisor(t, tt(t, mv("tiny", 10*time.Minute, 20*time.Minute, 10)), g, nil)

	adv := a.Tick(context.Background(), base)
	if adv.GrantedFloor < 5 {
		t.Fatalf("granted %d, below the policy floor of 5", adv.GrantedFloor)
	}
	// And scale-down must still be possible down to 5, no further.
	for i := 0; i < 8; i++ {
		g.Observe(saturation.Report{Saturation: 0.05, Binding: "nas-dispatch"},
			base.Add(time.Duration(i)*15*time.Second))
	}
	if d := g.Evaluate(5, base.Add(2*time.Minute)); d.Direction == autoscale.DirDown {
		t.Fatalf("scaled below the floor: %+v", d)
	}
}

// A stale prediction must not pin the fleet high forever.
func TestFloorExpires(t *testing.T) {
	g := gov(t, 3, 12)
	a := newAdvisor(t, tt(t, mv("IC101", 10*time.Minute, 20*time.Minute, 24000)), g, nil)
	adv := a.Tick(context.Background(), base)
	if adv.GrantedFloor <= 3 {
		t.Fatalf("no floor granted: %+v", adv)
	}

	// Long after the movement and its tail, the floor must be gone.
	far := base.Add(6 * time.Hour)
	for i := 0; i < 8; i++ {
		g.Observe(saturation.Report{Saturation: 0.05, Binding: "nas-dispatch"},
			far.Add(time.Duration(i)*15*time.Second))
	}
	d := g.Evaluate(8, far.Add(2*time.Minute))
	if d.Direction != autoscale.DirDown {
		t.Fatalf("floor did not expire: %s (%s)", d.Direction, d.Reason)
	}
}

// A prediction must NOT be able to override a refusal: if the binding
// resource says replicas will not help, pre-warming must not add them.
// This is the interaction that would be easiest to get wrong.
func TestPreWarmDoesNotOverrideRefusalAtFloor(t *testing.T) {
	g := gov(t, 3, 12)
	a := newAdvisor(t, tt(t, mv("IC101", 10*time.Minute, 20*time.Minute, 24000)), g, nil)
	adv := a.Tick(context.Background(), base)
	floor := adv.GrantedFloor

	// Already at the floor, and the shared pool is binding: the
	// governor must refuse to go further, floor or no floor.
	for i := 0; i < 8; i++ {
		g.Observe(saturation.Report{Saturation: 0.98, Binding: "udsf-pool", TotalQueued: 40},
			base.Add(time.Duration(i)*15*time.Second))
	}
	d := g.Evaluate(floor, base.Add(2*time.Minute))
	if d.Direction != autoscale.DirHold {
		t.Fatalf("direction = %s, want hold — udsf-pool refusal must still apply", d.Direction)
	}
	if d.Refused == nil {
		t.Fatal("refusal lost while a pre-warm floor was active")
	}
}

// A shorter lead than the reactive loop's own latency is a
// configuration error, not a tuning choice.
func TestRejectsUselesslyShortLead(t *testing.T) {
	_, err := New(Config{Target: "amf", Lead: time.Minute, Gov: gov(t, 3, 8), Log: quiet()}, nil)
	if err == nil {
		t.Fatal("accepted a lead shorter than the reactive latency")
	}
	if !strings.Contains(err.Error(), "reactive") {
		t.Errorf("error does not explain why: %v", err)
	}
}

func TestRequiresGovernor(t *testing.T) {
	if _, err := New(Config{Target: "amf", Lead: 10 * time.Minute, Log: quiet()}, nil); err == nil {
		t.Fatal("accepted a config with no governor")
	}
}

// ---------------------------------------------------------------------
// Narration
// ---------------------------------------------------------------------

type failingNarrator struct{}

func (failingNarrator) Explain(context.Context, Brief) (string, error) {
	return "", errors.New("model unreachable")
}

// Narration is a convenience. Its failure must not affect the proposal,
// which is the property that lets an operator run this with no model.
func TestNarratorFailureDoesNotAffectProposal(t *testing.T) {
	g := gov(t, 3, 12)
	a := newAdvisor(t, tt(t, mv("IC101", 10*time.Minute, 20*time.Minute, 24000)), g, failingNarrator{})

	adv := a.Tick(context.Background(), base)
	if adv.GrantedFloor <= 3 {
		t.Fatalf("proposal lost when narration failed: %+v", adv)
	}
	if adv.Narrative != "" {
		t.Errorf("narrative set despite failure: %q", adv.Narrative)
	}
}

func TestTemplateNarratorExplainsTheBindingTerm(t *testing.T) {
	g := gov(t, 3, 12)
	a := newAdvisor(t, tt(t, mv("IC101", 10*time.Minute, 20*time.Minute, 24000)), g, TemplateNarrator{})
	adv := a.Tick(context.Background(), base)

	for _, want := range []string{"timetable", "ATTACH BURST", "floor"} {
		if !strings.Contains(adv.Narrative, want) {
			t.Errorf("narrative missing %q:\n%s", want, adv.Narrative)
		}
	}
}

func TestTemplateNarratorFlagsAClampAsPlanning(t *testing.T) {
	out, err := TemplateNarrator{}.Explain(context.Background(), Brief{
		Target: "amf", At: base,
		Forecast:     Forecast{PeakDevices: 9000, Replicas: 20, Driver: "burst", From: base},
		GrantedFloor: 6, Clamped: true,
	})
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	if !strings.Contains(out, "PLANNING signal") {
		t.Errorf("clamp not framed as a planning signal:\n%s", out)
	}
}

func TestTemplateNarratorMentionsRefusals(t *testing.T) {
	out, _ := TemplateNarrator{}.Explain(context.Background(), Brief{
		Target: "amf", At: base,
		Forecast: Forecast{PeakDevices: 100, Replicas: 4, Driver: "contexts", From: base},
		Refusals: []RefusalSummary{{
			Binding: "udsf-pool", Count: 12,
			Why: "shared state store is the bottleneck", Suggest: "scale the UDSF",
		}},
	})
	if !strings.Contains(out, "udsf-pool") || !strings.Contains(out, "will not resolve") {
		t.Errorf("refusal advice missing:\n%s", out)
	}
}

func TestAdvisorStopIsIdempotent(t *testing.T) {
	a := newAdvisor(t, tt(t, mv("x", 10*time.Minute, 10*time.Minute, 10)), gov(t, 3, 8), nil)
	if err := a.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = a.Stop(context.Background())
		_ = a.Stop(context.Background())
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop deadlocked")
	}
}
