// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai

import "testing"

func TestEnergyPolicy_Decide(t *testing.T) {
	p := EnergyPolicy{Low: 0.2, High: 0.8}
	cases := []struct {
		score  float64
		action string
	}{
		{0.05, ActionCellSleep}, // sustained low → free capacity
		{0.5, ActionHold},       // mid-band → hold
		{0.95, ActionScaleOut},  // saturation → restore capacity
	}
	for _, c := range cases {
		got, rationale := p.Decide(Output{Score: c.score})
		if got != c.action {
			t.Errorf("score %.2f → %q, want %q", c.score, got, c.action)
		}
		if rationale == "" {
			t.Errorf("score %.2f: empty rationale", c.score)
		}
	}
}

func TestEnergyPolicy_Defaults(t *testing.T) {
	// Zero/invalid band → sane defaults (0.2/0.8), no oscillation band
	// collapse.
	p := EnergyPolicy{}
	if a, _ := p.Decide(Output{Score: 0.1}); a != ActionCellSleep {
		t.Errorf("default low band: got %q", a)
	}
	if a, _ := p.Decide(Output{Score: 0.9}); a != ActionScaleOut {
		t.Errorf("default high band: got %q", a)
	}
	// High <= Low is corrected.
	bad := EnergyPolicy{Low: 0.5, High: 0.3}
	if a, _ := bad.Decide(Output{Score: 0.6}); a != ActionHold {
		t.Errorf("corrected band mid: got %q", a)
	}
}
