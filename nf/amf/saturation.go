// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// saturation.go — the AMF's saturation sources, and the loop that
// turns them into the load-balancing weight the RAN uses.
//
// # THE CLOSED LOOP
//
// The AMF Set scales without a load balancer because the gNB does the
// choosing (see docs/N2-SCALING-ARCHITECTURE.md), and it chooses on the
// Relative AMF Capacity each AMF advertises. Until now that weight came
// only from NWDAF analytics — a correct but slow and optional path.
//
// Feeding it from LOCAL saturation closes the loop tightly: an AMF that
// is running out of whatever binds it first tells connected gNBs to
// send it less, within one poll period, with no dependency on an
// analytics function being deployed at all. That is the difference
// between an AMF set that degrades gracefully under uneven load and one
// that keeps accepting work into a queue it cannot drain.
package amf

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// goroutineCeiling is the ceiling the goroutine source measures
// against. Go's runtime hard-caps OS threads at 10,000 and dies if it
// is reached; an AMF holding goroutines per gNB association and per
// in-flight UE procedure can approach that under a registration storm.
// 8,000 leaves margin to see it coming rather than to discover it in a
// crash log.
var goroutineCeiling = config.OperatorInt("AMF_GOROUTINE_CEILING")

// ngapAssociationCeiling is the per-instance gNB association budget the
// capacity model assumes (scaling/core/DIMENSIONING.md sizes a region
// at ~417 per instance against a 50,000 ceiling). It is a PLANNING
// figure, not a measured limit -- the point of the gauge is to notice
// if a deployment ever approaches it, since the whole no-load-balancer
// N2 architecture rests on associations being cheap.
var ngapAssociationCeiling = config.OperatorInt("AMF_NGAP_ASSOCIATION_CEILING")

// gmmLatencySLO is the budget for one NAS procedure dispatch through
// the gmm layer, including its UDSF round trips. Not a 3GPP figure —
// TS 24.501's T3510/T3550 timers are seconds and are the UE's patience,
// not ours. 250ms is an internal objective chosen so that the tail has
// somewhere to degrade before the UE's own timers expire.
var gmmLatencySLO = config.OperatorDuration("AMF_GMM_LATENCY_SLO")

// amfSaturation bundles the AMF's own sources so the app wiring and
// the capacity loop can share them.
type amfSaturation struct {
	reg *saturation.Registry

	// dispatch counts NAS procedures in flight. Unbounded by design:
	// the AMF does not admission-control NAS today, so claiming a
	// ceiling would be inventing one. It still reports depth, which is
	// what makes a backlog visible.
	dispatch *saturation.ConcurrencySource

	// gmmLatency is the leading indicator. Queueing shows up in the
	// tail before any resource gauge pins.
	gmmLatency *saturation.LatencySource
}

// newAMFSaturation builds the registry and the sources the AMF always
// has. Sources that depend on optional subsystems (the UDSF pool, the
// NGAP association count) are added by the caller once those exist.
func newAMFSaturation() *amfSaturation {
	s := &amfSaturation{
		reg:        saturation.New("amf"),
		dispatch:   saturation.NewConcurrencySource("nas-dispatch", "procedures", 0),
		gmmLatency: saturation.NewLatencySource("gmm-latency", gmmLatencySLO, 0.99, 512),
	}
	s.reg.Add(s.dispatch)
	s.reg.Add(s.gmmLatency)
	// Process-wide: goroutines, heap against GOMEMLIMIT, and the CPU
	// the collector takes to hold that heap. Memory is the one
	// resource whose exhaustion is not gradual — the container is
	// OOM-killed, and the restart reads as a fault rather than as a
	// capacity finding unless something watched the approach.
	saturation.AddProcessSources(s.reg, goroutineCeiling)
	return s
}

// addNGAPAssociations registers the gNB association count against the
// per-instance ceiling the capacity model assumes. count must be cheap
// and non-blocking — it is called on every scrape.
func (s *amfSaturation) addNGAPAssociations(count func() int, limit int) {
	s.reg.Add(saturation.NewQueueSource("ngap-associations", count, limit))
}

// ---------------------------------------------------------------------
// saturation -> Relative AMF Capacity
// ---------------------------------------------------------------------

// saturationCapacityPeriod is how often local saturation is folded into
// the advertised weight. Short enough that a gNB stops overloading a
// hot AMF within a few seconds; long enough that the weight does not
// oscillate on one slow UDSF round trip, and that we are nowhere near
// spamming AMF Configuration Update at connected gNBs.
var saturationCapacityPeriod = config.OperatorDuration("AMF_SATURATION_CAPACITY_PERIOD")

// capacityFromSaturation maps saturation onto TS 38.413 §9.3.1.32's
// Relative AMF Capacity (0..255).
//
// The mapping is deliberately NOT linear. Below the watch band an AMF
// advertises full capacity: shading the weight while there is real
// headroom just makes the set's load lumpy for no benefit. Past that it
// falls away steeply, reaching a floor rather than zero — a saturated
// AMF must keep a small share, because zero would strand any UE whose
// GUTI it minted and force a reroute storm at the worst moment.
func capacityFromSaturation(sat float64) uint8 {
	const (
		full  = 255.0
		floor = 16.0
		knee  = 0.70 // start shading here (LevelWatch)
		hard  = 1.00 // at or past capacity -> floor
	)
	switch {
	case sat <= knee:
		return uint8(full)
	case sat >= hard:
		return uint8(floor)
	default:
		// Linear from full at the knee down to floor at capacity.
		frac := (sat - knee) / (hard - knee)
		return uint8(full - frac*(full-floor))
	}
}

// saturationCapacityPoller folds local saturation into the advertised
// Relative AMF Capacity on a fixed period.
//
// It coexists with the NWDAF poller rather than replacing it: NWDAF
// sees the network, this sees the instance, and whichever reports the
// worse condition should win. Both drive the same UpdateRelativeCapacity
// seam, which only broadcasts on a CHANGE, so the two racing to write
// the same value costs nothing.
type saturationCapacityPoller struct {
	sat    *saturation.Registry
	dst    capacityUpdater
	period time.Duration
	log    *slog.Logger

	stop   chan struct{}
	doneWG sync.WaitGroup
	once   sync.Once
}

func newSaturationCapacityPoller(sat *saturation.Registry, dst capacityUpdater,
	period time.Duration, log *slog.Logger) *saturationCapacityPoller {
	if period <= 0 {
		period = saturationCapacityPeriod
	}
	return &saturationCapacityPoller{
		sat: sat, dst: dst, period: period, log: log,
		stop: make(chan struct{}),
	}
}

func (p *saturationCapacityPoller) Name() string { return "saturation-capacity" }

func (p *saturationCapacityPoller) Start(_ context.Context) error {
	p.doneWG.Add(1)
	go func() {
		defer p.doneWG.Done()
		t := time.NewTicker(p.period)
		defer t.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-t.C:
				p.tick()
			}
		}
	}()
	p.log.Info("amf: saturation-driven capacity loop started",
		"period", p.period, "goroutineCeiling", goroutineCeiling)
	return nil
}

func (p *saturationCapacityPoller) tick() {
	rep := p.sat.Snapshot()
	cap8 := capacityFromSaturation(rep.Saturation)

	n, err := p.dst.UpdateRelativeCapacity(cap8)
	if err != nil {
		p.log.Warn("amf: capacity update from saturation failed",
			"saturation", rep.Saturation, "err", err)
		return
	}
	if n > 0 {
		// Only log when the weight actually changed and reached gNBs —
		// UpdateRelativeCapacity returns 0 for an unchanged value, and
		// a line every 10s would bury the ones that matter.
		p.log.Info("amf: advertised capacity re-derived from local saturation",
			"saturation", rep.Saturation, "binding", rep.Binding,
			"level", rep.Level, "capacity", cap8, "gnbs", n)
	}
	if rep.Level == saturation.LevelSaturated {
		p.log.Warn("amf: instance saturated",
			"saturation", rep.Saturation, "binding", rep.Binding,
			"queued", rep.TotalQueued)
	}
}

func (p *saturationCapacityPoller) Stop(_ context.Context) error {
	p.once.Do(func() { close(p.stop) })
	p.doneWG.Wait()
	return nil
}
