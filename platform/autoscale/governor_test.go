// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package autoscale

import (
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

var t0 = time.Date(2026, 8, 15, 4, 0, 0, 0, time.UTC)

// feed drives n observations spaced `every` apart, ending at t0+span.
func feed(g *Governor, sat float64, binding string, queued float64, n int, every time.Duration) time.Time {
	now := t0
	for i := 0; i < n; i++ {
		g.Observe(saturation.Report{
			Saturation: sat, Binding: binding, TotalQueued: queued,
		}, now)
		now = now.Add(every)
	}
	return now.Add(-every)
}

func govWith(t *testing.T, p Policy) *Governor {
	t.Helper()
	g, err := NewGovernor(p)
	if err != nil {
		t.Fatalf("NewGovernor: %v", err)
	}
	return g
}

func testPolicy() Policy {
	p := AMFPolicy(3, 8)
	p.SustainWindow = 60 * time.Second
	return p
}

// The headline behaviour: high saturation on a resource replicas
// relieve produces a scale-up, bounded by StepUp.
func TestScalesUpOnRelievableResource(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.92, "nas-dispatch", 0, 8, 15*time.Second)

	d := g.Evaluate(3, now)
	if d.Direction != DirUp {
		t.Fatalf("direction = %s, want up (%s)", d.Direction, d.Reason)
	}
	if d.To != 5 { // StepUp = 2
		t.Fatalf("to = %d, want 5", d.To)
	}
	if d.Refused != nil {
		t.Fatalf("unexpected refusal: %+v", d.Refused)
	}
}

// THE central rule. The AMF at the 10K rung was bound by its UDSF
// pool; adding replicas would have added connections to the same
// saturated store. The governor must refuse and say what to do instead.
func TestRefusesToScaleWhenSharedPoolIsBinding(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.97, "udsf-pool", 40, 8, 15*time.Second)

	d := g.Evaluate(3, now)
	if d.Direction != DirHold {
		t.Fatalf("direction = %s, want hold", d.Direction)
	}
	if d.Refused == nil {
		t.Fatal("no refusal recorded — the operator cannot tell this from a governor that is simply asleep")
	}
	if d.Refused.Wanted != DirUp {
		t.Errorf("refused.wanted = %s, want up", d.Refused.Wanted)
	}
	if d.Refused.Suggest == "" {
		t.Error("refusal carries no suggestion — 'refused' alone is not actionable")
	}
	if d.Refused.Hard {
		t.Error("a shared-pool refusal is a policy judgement, not a hard bound")
	}
}

// Approaching the runtime thread ceiling is usually a leak, not load.
func TestEscalatesOnGoroutineCeiling(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.96, "goroutines", 0, 8, 15*time.Second)

	d := g.Evaluate(3, now)
	if d.Direction != DirHold || d.Refused == nil {
		t.Fatalf("want a refusal, got %s / %+v", d.Direction, d.Refused)
	}
	if d.Refused.Suggest == "" {
		t.Error("escalation should say what to look at")
	}
}

// THE OTHER central rule. Utilisation falling while work is queued
// means blocked, not idle. Scaling down there removes capacity from
// something already stuck.
func TestRefusesScaleDownWhileWorkIsQueued(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.10, "udsf-pool", 25, 8, 15*time.Second)

	d := g.Evaluate(6, now)
	if d.Direction != DirHold {
		t.Fatalf("direction = %s, want hold — low utilisation with a backlog is not idleness", d.Direction)
	}
	if d.Refused == nil || d.Refused.Wanted != DirDown {
		t.Fatalf("want a recorded down-refusal, got %+v", d.Refused)
	}
}

func TestScalesDownWhenGenuinelyIdle(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.10, "nas-dispatch", 0, 8, 15*time.Second)

	d := g.Evaluate(6, now)
	if d.Direction != DirDown {
		t.Fatalf("direction = %s, want down (%s)", d.Direction, d.Reason)
	}
	if d.To != 5 { // StepDown = 1 — deliberately slower than up
		t.Fatalf("to = %d, want 5", d.To)
	}
}

func TestRespectsFloorAndCeiling(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.05, "nas-dispatch", 0, 8, 15*time.Second)
	if d := g.Evaluate(3, now); d.Direction != DirHold {
		t.Errorf("at Min: direction = %s, want hold", d.Direction)
	}

	g2 := govWith(t, testPolicy())
	now2 := feed(g2, 0.95, "nas-dispatch", 0, 8, 15*time.Second)
	d := g2.Evaluate(8, now2)
	if d.Direction != DirHold {
		t.Errorf("at Max: direction = %s, want hold", d.Direction)
	}
	if d.Refused == nil || d.Refused.Hard {
		t.Errorf("at Max the refusal should be soft (operator can raise Max): %+v", d.Refused)
	}
}

// The protocol bound. An AMF set cannot exceed 64 members because the
// pointer is 6 bits; the refusal must be marked HARD so an operator
// does not go looking for a config knob that raises it.
func TestHardBoundAtAMFSetPointerLimit(t *testing.T) {
	p := AMFPolicy(3, AMFSetPointerLimit)
	p.SustainWindow = 60 * time.Second
	g := govWith(t, p)
	now := feed(g, 0.99, "nas-dispatch", 0, 8, 15*time.Second)

	d := g.Evaluate(AMFSetPointerLimit, now)
	if d.Direction != DirHold {
		t.Fatalf("direction = %s, want hold at the pointer limit", d.Direction)
	}
	if d.Refused == nil || !d.Refused.Hard {
		t.Fatalf("want a HARD refusal at the 64-pointer limit, got %+v", d.Refused)
	}
	if d.Refused.Suggest == "" {
		t.Error("a hard bound must say what to do instead (add a set)")
	}
}

// A policy whose Max exceeds the protocol bound is a config bug and
// must fail at startup, not silently produce impossible decisions.
func TestPolicyRejectsMaxAboveHardBound(t *testing.T) {
	p := AMFPolicy(3, AMFSetPointerLimit+1)
	if err := p.Validate(); err == nil {
		t.Fatal("Max above the pointer limit was accepted")
	}
}

func TestPolicyRejectsOverlappingThresholds(t *testing.T) {
	p := Policy{Target: "amf", Min: 1, Max: 4, ScaleUpAt: 0.5, ScaleDownBelow: 0.7}
	if err := p.Validate(); err == nil {
		t.Fatal("overlapping thresholds accepted — this guarantees oscillation")
	}
}

// A single spike must not move the fleet.
func TestSingleSpikeDoesNotScale(t *testing.T) {
	g := govWith(t, testPolicy())
	now := t0
	for i := 0; i < 6; i++ {
		g.Observe(saturation.Report{Saturation: 0.20, Binding: "nas-dispatch"}, now)
		now = now.Add(15 * time.Second)
	}
	g.Observe(saturation.Report{Saturation: 0.99, Binding: "nas-dispatch"}, now)

	if d := g.Evaluate(3, now); d.Direction != DirHold {
		t.Fatalf("one spike produced %s — the sustain window did not hold", d.Direction)
	}
}

// A freshly started governor has not been watching long enough to know
// anything, even if its first samples are all high.
func TestPartialWindowIsNotSustained(t *testing.T) {
	g := govWith(t, testPolicy())
	now := t0
	for i := 0; i < 2; i++ {
		g.Observe(saturation.Report{Saturation: 0.99, Binding: "nas-dispatch"}, now)
		now = now.Add(5 * time.Second)
	}
	if d := g.Evaluate(3, now); d.Direction != DirHold {
		t.Fatalf("acted on a partial window: %s (%s)", d.Direction, d.Reason)
	}
}

func TestCooldownBlocksRepeatAction(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.95, "nas-dispatch", 0, 8, 15*time.Second)

	d := g.Evaluate(3, now)
	if d.Direction != DirUp {
		t.Fatalf("first evaluation = %s, want up", d.Direction)
	}
	g.Record(d, now)

	// Keep the pressure on and re-evaluate inside the cooldown.
	later := now.Add(30 * time.Second)
	g.Observe(saturation.Report{Saturation: 0.95, Binding: "nas-dispatch"}, later)
	d2 := g.Evaluate(5, later)
	if d2.Direction != DirHold {
		t.Fatalf("acted during cooldown: %s", d2.Direction)
	}

	// Past CooldownUp it may act again.
	after := now.Add(testPolicy().CooldownUp + time.Minute)
	for tm := later; !tm.After(after); tm = tm.Add(15 * time.Second) {
		g.Observe(saturation.Report{Saturation: 0.95, Binding: "nas-dispatch"}, tm)
	}
	if d3 := g.Evaluate(5, after); d3.Direction != DirUp {
		t.Fatalf("still blocked after cooldown: %s (%s)", d3.Direction, d3.Reason)
	}
}

// A failed actuation must not start a cooldown — Record is only called
// on success, and Record on an unchanged decision must be a no-op.
func TestRecordIgnoresUnchangedDecisions(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.50, "nas-dispatch", 0, 8, 15*time.Second)
	d := g.Evaluate(4, now)
	if d.Changed() {
		t.Fatalf("expected a hold inside the band, got %s", d.Direction)
	}
	g.Record(d, now)
	if _, in := g.inCooldown(now); in {
		t.Fatal("a hold started a cooldown")
	}
}

// An NF that cannot say what binds it must not be scaled DOWN on that
// ignorance — saturation 0 there means "unknown", not "idle".
func TestUnknownBindingProducesNoAction(t *testing.T) {
	g := govWith(t, testPolicy())
	now := t0
	for i := 0; i < 8; i++ {
		g.Observe(saturation.Report{Saturation: 0, Binding: ""}, now)
		now = now.Add(15 * time.Second)
	}
	d := g.Evaluate(6, now.Add(-15*time.Second))
	if d.Direction != DirHold {
		t.Fatalf("direction = %s, want hold on unknown binding", d.Direction)
	}
	if d.Refused != nil {
		t.Errorf("unknown binding is not a refusal, it is absence of evidence: %+v", d.Refused)
	}
}

func TestEvaluateWithNoHistory(t *testing.T) {
	g := govWith(t, testPolicy())
	d := g.Evaluate(3, t0)
	if d.Direction != DirHold || d.Reason == "" {
		t.Fatalf("want an explained hold, got %+v", d)
	}
}

// Unknown resources default to scaling: refusing everything unregistered
// would make the governor useless as new sources are added.
func TestUnknownResourceUsesDefaultAction(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.95, "some-new-source", 0, 8, 15*time.Second)
	if d := g.Evaluate(3, now); d.Direction != DirUp {
		t.Fatalf("direction = %s, want up via DefaultAction (%s)", d.Direction, d.Reason)
	}
}

func TestDecisionStringCarriesTheRefusal(t *testing.T) {
	g := govWith(t, testPolicy())
	now := feed(g, 0.97, "udsf-pool", 5, 8, 15*time.Second)
	s := g.Evaluate(3, now).String()
	for _, want := range []string{"udsf-pool", "refused", "try:"} {
		if !contains(s, want) {
			t.Errorf("decision string missing %q:\n%s", want, s)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
