// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// forecast.go — timetable to replica floor.
//
// The arithmetic is deliberately simple and auditable. Every step is a
// division an operator can check by hand, because a capacity decision
// nobody can reproduce is a capacity decision nobody will trust.
package advisor

import (
	"fmt"
	"math"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// CapacityModel converts predicted devices into a replica count. The
// figures mirror the ones in scaling/core/DIMENSIONING.md, and carry
// the same caveat: DevicesPerReplica and RegistrationsPerSecPerReplica
// are the weakest inputs in the whole chain, measured at the 10K rung
// on hardware unlike production.
type CapacityModel struct {
	// DevicesPerReplica is how many attached devices one replica holds
	// comfortably. Drives the steady-state part of the floor.
	DevicesPerReplica int

	// RegistrationsPerSecPerReplica bounds the ATTACH BURST, which is
	// usually what actually binds: a service entering an area attaches
	// its whole consist within seconds, and that transient is far
	// sharper than the steady context count it settles into.
	RegistrationsPerSecPerReplica float64

	// AttachWindow is how long a movement's devices take to attach.
	// Shorter window, sharper burst, more replicas.
	AttachWindow time.Duration

	// Headroom multiplies the computed floor (1.2 = 20% margin).
	Headroom float64
}

// DefaultCapacityModel mirrors scaling/core/dimension.py's placeholders.
func DefaultCapacityModel() CapacityModel {
	return CapacityModel{
		DevicesPerReplica:             config.OperatorInt("AMF_ADVISOR_DEVICES_PER_REPLICA"),
		RegistrationsPerSecPerReplica: config.OperatorFloat64("ADVISOR_REGISTRATIONS_PER_SECOND_PER_REPLICA"),
		AttachWindow:                  config.OperatorDuration("AMF_ADVISOR_ATTACH_WINDOW"),
		Headroom:                      config.OperatorFloat64("ADVISOR_HEADROOM_FACTOR"),
	}
}

func (c CapacityModel) normalise() CapacityModel {
	if c.DevicesPerReplica <= 0 {
		c.DevicesPerReplica = config.OperatorInt("AMF_ADVISOR_DEVICES_PER_REPLICA")
	}
	if c.RegistrationsPerSecPerReplica <= 0 {
		c.RegistrationsPerSecPerReplica = config.OperatorFloat64("ADVISOR_REGISTRATIONS_PER_SECOND_PER_REPLICA")
	}
	if c.AttachWindow <= 0 {
		c.AttachWindow = config.OperatorDuration("AMF_ADVISOR_ATTACH_WINDOW")
	}
	if c.Headroom < 1 {
		c.Headroom = config.OperatorFloat64("ADVISOR_HEADROOM_FACTOR")
	}
	return c
}

// Forecast is what the timetable implies for one lead window.
type Forecast struct {
	// From and Until bound the window this forecast covers.
	From, Until time.Time `json:"-"`

	// PeakDevices is the largest concurrent device count in the window.
	PeakDevices int `json:"peakDevices"`

	// AttachRate is the implied registrations/s during the sharpest
	// burst — usually the binding term, not PeakDevices.
	AttachRate float64 `json:"attachRatePerSec"`

	// ReplicasForContexts / ReplicasForBurst are the two candidate
	// answers; Replicas is the larger, with headroom applied. Both are
	// reported so an operator can see WHICH one drove the number.
	ReplicasForContexts int `json:"replicasForContexts"`
	ReplicasForBurst    int `json:"replicasForBurst"`
	Replicas            int `json:"replicas"`

	// Driver names the binding term: "burst" or "contexts".
	Driver string `json:"driver"`

	// Movements are the services behind the peak, as evidence.
	Movements []Movement `json:"movements,omitempty"`
}

// Predict computes the floor implied by the timetable over
// [now+lead, now+lead+horizon).
//
// The window starts at now+lead, not now: the point is to have
// capacity ready BEFORE the load lands, and lead must therefore exceed
// the reactive loop's own latency (~5 min). Predicting for the current
// instant would simply reproduce the lag it exists to remove.
func Predict(t *Timetable, model CapacityModel, area string,
	now time.Time, lead, horizon time.Duration) Forecast {

	model = model.normalise()
	from := now.Add(lead)
	until := from.Add(horizon)

	f := Forecast{From: from, Until: until}
	if t == nil {
		return f
	}
	peak, movements := t.PeakDevices(from, until, area)
	if peak == 0 {
		return f
	}
	f.PeakDevices = peak
	f.Movements = movements

	// Steady-state: how many replicas hold that many contexts.
	f.ReplicasForContexts = ceilDiv(peak, model.DevicesPerReplica)

	// Burst: the devices arriving in the window's sharpest movement
	// attach within AttachWindow. Using the PEAK rather than the sum is
	// intentional -- services that arrive an hour apart do not share a
	// burst, and charging them as if they did would over-provision on
	// every quiet timetable.
	largest := 0
	for _, m := range movements {
		if m.Devices > largest {
			largest = m.Devices
		}
	}
	f.AttachRate = float64(largest) / model.AttachWindow.Seconds()
	f.ReplicasForBurst = int(math.Ceil(f.AttachRate / model.RegistrationsPerSecPerReplica))

	f.Replicas = f.ReplicasForContexts
	f.Driver = "contexts"
	if f.ReplicasForBurst > f.Replicas {
		f.Replicas = f.ReplicasForBurst
		f.Driver = "burst"
	}
	f.Replicas = int(math.Ceil(float64(f.Replicas) * model.Headroom))
	if f.Replicas < 1 {
		f.Replicas = 1
	}
	return f
}

// Summary renders the forecast for a log line or an operator view.
func (f Forecast) Summary() string {
	if f.PeakDevices == 0 {
		return "no scheduled movements in the lead window"
	}
	return fmt.Sprintf(
		"%d devices peak from %d movement(s) at %s; %.0f attach/s implies %d replicas (%s-bound; contexts %d, burst %d)",
		f.PeakDevices, len(f.Movements), f.From.Format(time.RFC3339),
		f.AttachRate, f.Replicas, f.Driver, f.ReplicasForContexts, f.ReplicasForBurst)
}

func ceilDiv(a, b int) int {
	if b <= 0 {
		return 0
	}
	return (a + b - 1) / b
}
