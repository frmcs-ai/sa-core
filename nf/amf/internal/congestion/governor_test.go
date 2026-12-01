// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package congestion

import (
	"io"
	"log/slog"
	"testing"
)

type fixedReporter struct{ u float64 }

func (f *fixedReporter) Saturation() (float64, string) { return f.u, "test" }

func newGov(t *testing.T) (*Governor, *Controller, *fixedReporter) {
	t.Helper()
	rep := &fixedReporter{}
	ctl := New()
	g := NewGovernor(rep, ctl, GovernorOptions{EaseSamples: 3},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	return g, ctl, rep
}

func TestGovernorRaisesOnOneSample(t *testing.T) {
	g, ctl, rep := newGov(t)

	rep.u = 0.5
	g.Step()
	if ctl.Level() != CongestionNone {
		t.Fatalf("level %v at 0.5 utilisation", ctl.Level())
	}

	// A storm does not wait for confirmation.
	rep.u = 0.78
	g.Step()
	if ctl.Level() != CongestionLight {
		t.Fatalf("level %v at 0.78, want light", ctl.Level())
	}
	rep.u = 0.95
	g.Step()
	if ctl.Level() != CongestionHeavy {
		t.Fatalf("level %v at 0.95, want heavy", ctl.Level())
	}
}

// The point of the whole type: shedding lowers the measured
// utilisation, so a symmetric rule would clear the level and readmit
// the storm on the strength of a number that shedding produced.
func TestGovernorEasesOnlyOnSustainedHeadroom(t *testing.T) {
	g, ctl, rep := newGov(t)

	rep.u = 0.95
	g.Step()
	if ctl.Level() != CongestionHeavy {
		t.Fatal("setup: not heavy")
	}

	// Below the heavy raise threshold but above its CLEAR threshold —
	// the deadband. No easing at all, however long it lasts.
	rep.u = 0.85
	for i := 0; i < 10; i++ {
		g.Step()
	}
	if ctl.Level() != CongestionHeavy {
		t.Fatalf("eased to %v inside the deadband", ctl.Level())
	}

	// Genuinely below the clear threshold, but not yet for long enough.
	rep.u = 0.5
	g.Step()
	g.Step()
	if ctl.Level() != CongestionHeavy {
		t.Fatalf("eased after 2 of 3 samples (level %v)", ctl.Level())
	}
	g.Step()
	if ctl.Level() != CongestionLight {
		t.Fatalf("level %v after 3 clear samples, want light", ctl.Level())
	}

	// And only ONE step: heavy→none in a single move would readmit
	// everything at once.
	g.Step()
	g.Step()
	if ctl.Level() != CongestionLight {
		t.Fatalf("stepped past light too early (level %v)", ctl.Level())
	}
	g.Step()
	if ctl.Level() != CongestionNone {
		t.Fatalf("level %v after a second sustained window, want none", ctl.Level())
	}
}

// A single sample back inside the deadband restarts the count. Easing
// must require CONSECUTIVE evidence, not a running tally.
func TestGovernorEaseCounterResetsOnRelapse(t *testing.T) {
	g, ctl, rep := newGov(t)

	rep.u = 0.95
	g.Step()

	rep.u = 0.5
	g.Step()
	g.Step()
	rep.u = 0.85 // relapse into the deadband
	g.Step()
	rep.u = 0.5
	g.Step()
	g.Step()
	if ctl.Level() != CongestionHeavy {
		t.Fatalf("eased at %v — the counter did not reset on relapse", ctl.Level())
	}
	g.Step()
	if ctl.Level() != CongestionLight {
		t.Fatalf("level %v after a fresh window of 3", ctl.Level())
	}
}

// Raise thresholds must sit above clear thresholds, or the level
// chatters across one boundary at the poll period.
func TestGovernorDefaultsHaveADeadband(t *testing.T) {
	var o GovernorOptions
	o.withDefaults()
	if o.LightClear >= o.LightAt {
		t.Fatalf("light: clear %.2f >= raise %.2f", o.LightClear, o.LightAt)
	}
	if o.HeavyClear >= o.HeavyAt {
		t.Fatalf("heavy: clear %.2f >= raise %.2f", o.HeavyClear, o.HeavyAt)
	}
	if o.LightAt >= o.HeavyAt {
		t.Fatalf("light raise %.2f is not below heavy raise %.2f", o.LightAt, o.HeavyAt)
	}
}

// Staying at heavy must not accumulate ease credit for later.
func TestGovernorHighSampleClearsEaseCredit(t *testing.T) {
	g, ctl, rep := newGov(t)
	rep.u = 0.95
	g.Step()

	rep.u = 0.5
	g.Step()
	g.Step()
	rep.u = 0.99 // still saturated
	g.Step()
	rep.u = 0.5
	g.Step()
	if ctl.Level() != CongestionHeavy {
		t.Fatalf("eased at %v — ease credit survived a saturated sample", ctl.Level())
	}
}
