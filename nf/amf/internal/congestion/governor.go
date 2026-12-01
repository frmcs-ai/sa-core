// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package congestion

import (
	"context"
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Reporter is the slice of platform/observability/saturation.Registry
// the governor needs. An interface so this package does not depend on
// the saturation package, and so the loop is testable by handing it a
// number.
type Reporter interface {
	Saturation() (utilisation float64, binding string)
}

// Governor drives a Controller's level from what the NF's own
// saturation surfaces report.
//
// # WHY DRIVE IT FROM SATURATION AND NOT A REQUEST COUNTER
//
// A rate threshold ("shed above N registrations/s") has to be tuned per
// deployment and goes stale the moment the shape of the load changes:
// N registrations/s is a different amount of work with a slow UDR than
// with a fast one. The saturation surfaces already answer the question
// that actually matters — how close the binding resource is to its
// capacity — and they name which resource it is. Shedding on the same
// number that the operator's report binds on means the two can never
// disagree about whether the NF is in trouble.
//
// # RAISE FAST, EASE SLOWLY — AND WHY IT IS NOT SYMMETRIC
//
// Once shedding starts, the measurement stops describing demand. What
// the surfaces report is the load that was ADMITTED, which shedding has
// by construction pushed down. Treating that as "the storm is over"
// and clearing the level readmits the full storm, which raises the
// level again: a loop that oscillates at exactly the period of the
// poll interval, and which looks from the outside like the AMF
// flapping for no reason.
//
// So the asymmetry is deliberate and is the substance of this type:
//
//   - raising takes ONE sample above the threshold — a storm does not
//     wait for confirmation;
//   - easing takes EaseSamples consecutive samples below a LOWER
//     threshold (a deadband), so it takes sustained evidence, gathered
//     over a real interval, that the headroom is genuine.
type Governor struct {
	rep  Reporter
	ctl  *Controller
	log  *slog.Logger
	opts GovernorOptions

	// below counts consecutive samples under the ease threshold for
	// the current level. Reset on any sample that does not qualify.
	below int
}

// GovernorOptions tunes the loop. Zero values take the defaults.
type GovernorOptions struct {
	// Interval between samples. Default 2s — fast enough that a storm
	// is met in seconds, slow enough that the loop is not itself load.
	Interval time.Duration

	// LightAt / HeavyAt are the utilisations that RAISE the level.
	// Defaults 0.75 / 0.90.
	//
	// Light starts well before the knee on purpose: the cheapest
	// moment to shed is while there is still headroom to recover in.
	// By the time a resource is at 100% the queues are already deep
	// and shedding only stops them growing.
	LightAt float64
	HeavyAt float64

	// LightClear / HeavyClear are the utilisations that permit EASING
	// one step. They are below the raise thresholds by design — equal
	// values would make the level chatter across a single boundary.
	// Defaults 0.65 / 0.80.
	LightClear float64
	HeavyClear float64

	// EaseSamples is how many consecutive qualifying samples are
	// needed to step down. Default 5 — with the default interval,
	// ten seconds of sustained headroom.
	EaseSamples int
}

func (o *GovernorOptions) withDefaults() {
	if o.Interval <= 0 {
		o.Interval = config.OperatorDuration("AMF_CONGESTION_GOVERNOR_INTERVAL")
	}
	if o.LightAt <= 0 {
		o.LightAt = config.OperatorFloat64("AMF_CONGESTION_LIGHT_AT")
	}
	if o.HeavyAt <= 0 {
		o.HeavyAt = config.OperatorFloat64("AMF_CONGESTION_HEAVY_AT")
	}
	if o.LightClear <= 0 {
		o.LightClear = config.OperatorFloat64("AMF_CONGESTION_LIGHT_CLEAR")
	}
	if o.HeavyClear <= 0 {
		o.HeavyClear = config.OperatorFloat64("AMF_CONGESTION_HEAVY_CLEAR")
	}
	if o.EaseSamples <= 0 {
		o.EaseSamples = config.OperatorInt("AMF_CONGESTION_EASE_SAMPLES")
	}
}

// NewGovernor wires a Reporter to a Controller.
func NewGovernor(rep Reporter, ctl *Controller, opts GovernorOptions, log *slog.Logger) *Governor {
	opts.withDefaults()
	if log == nil {
		log = slog.Default()
	}
	return &Governor{rep: rep, ctl: ctl, log: log, opts: opts}
}

// Name implements lifecycle.Component.
func (g *Governor) Name() string { return "congestion-governor" }

// Start runs the loop until ctx is cancelled. It is a plain goroutine
// with a ticker; the caller owns the context.
func (g *Governor) Start(ctx context.Context) error {
	go func() {
		t := time.NewTicker(g.opts.Interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				g.Step()
			}
		}
	}()
	return nil
}

// Stop implements lifecycle.Component. The loop ends with its context;
// clearing the level here would readmit everything during a shutdown,
// which is the opposite of what a draining AMF wants.
func (g *Governor) Stop(context.Context) error { return nil }

// Step takes one sample and applies the transition. Exported so the
// test drives it deterministically rather than sleeping on a ticker.
func (g *Governor) Step() {
	u, binding := g.rep.Saturation()
	cur := g.ctl.Level()
	next := g.next(cur, u)
	if next == cur {
		return
	}
	g.ctl.SetLevel(next)
	g.below = 0
	g.log.Warn("amf: 5GMM congestion level changed",
		"from", cur.String(), "to", next.String(),
		"saturation", u, "binding", binding)
}

// next is the transition function, split out so it is testable without
// a clock or a controller.
func (g *Governor) next(cur CongestionLevel, u float64) CongestionLevel {
	// RAISE — one sample is enough.
	switch {
	case u >= g.opts.HeavyAt:
		g.below = 0
		return CongestionHeavy
	case u >= g.opts.LightAt:
		g.below = 0
		if cur < CongestionLight {
			return CongestionLight
		}
		return cur
	}

	// EASE — one step at a time, and only on sustained evidence.
	// Stepping heavy→none directly would readmit the whole storm on
	// the strength of a measurement that shedding itself produced.
	var clear float64
	switch cur {
	case CongestionHeavy:
		clear = g.opts.HeavyClear
	case CongestionLight:
		clear = g.opts.LightClear
	default:
		g.below = 0
		return CongestionNone
	}
	if u >= clear {
		g.below = 0
		return cur
	}
	g.below++
	if g.below < g.opts.EaseSamples {
		return cur
	}
	return cur - 1
}

// String names a level for logs and the saturation report.
func (l CongestionLevel) String() string {
	switch l {
	case CongestionLight:
		return "light"
	case CongestionHeavy:
		return "heavy"
	default:
		return "none"
	}
}
