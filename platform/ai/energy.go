// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai

import "fmt"

// Energy-saving closed-loop actions. CELL_SLEEP / SCALE_IN free
// capacity when sustained load is low; SCALE_OUT restores it when load
// is high; HOLD otherwise. The action is advisory — a real deployment's
// Actuator applies it via the management plane / PCF.
const (
	ActionCellSleep = "ENERGY_SAVING_CELL_SLEEP"
	ActionScaleOut  = "SCALE_OUT"
	ActionHold      = "HOLD"
)

// EnergyPolicy is a MAPE-K Plan rule for energy saving: it maps a
// load/utilisation score (0..1, e.g. the NWDAF NF-load analytic
// normalised) to an energy-saving decision using a low/high watermark
// band with hysteresis. The control target is the energy saving state
// of a cell/NF (TS 28.310 §6.2) and it improves the 5GC Energy
// Efficiency KPI (TS 28.554 §6.7.4); the concrete band is operator
// policy, so no normative §-citation attaches to the thresholds.
//
// Below Low → recommend freeing capacity (cell sleep / scale-in);
// above High → restore it (scale-out); the band between is HOLD, so a
// target near a single threshold does not oscillate.
type EnergyPolicy struct {
	Low  float64 // e.g. 0.2 — below this, sustained under-utilisation
	High float64 // e.g. 0.8 — above this, saturation
}

// Decide implements Policy.
func (p EnergyPolicy) Decide(o Output) (string, string) {
	low, high := p.Low, p.High
	if low <= 0 {
		low = 0.2
	}
	if high <= 0 || high <= low {
		high = 0.8
	}
	switch {
	case o.Score < low:
		return ActionCellSleep, fmt.Sprintf("load %.3f < low %.3f — free capacity (energy saving)", o.Score, low)
	case o.Score > high:
		return ActionScaleOut, fmt.Sprintf("load %.3f > high %.3f — restore capacity", o.Score, high)
	default:
		return ActionHold, fmt.Sprintf("load %.3f within [%.3f,%.3f] — hold", o.Score, low, high)
	}
}
