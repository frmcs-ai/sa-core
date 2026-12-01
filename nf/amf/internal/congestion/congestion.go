// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package congestion implements 5GMM congestion control (TS 24.501 §5.3.10).
//
// # WHY NGAP OVERLOAD IS NOT ENOUGH
//
// The AMF already implements NGAP OVERLOAD START / STOP (TS 38.413
// §8.7.7). That is a RAN-facing lever: it tells a gNB to throttle what
// it forwards. It protects the AMF, and it is the wrong tool for the
// case that actually matters.
//
// After a regional outage, every UE in that region re-registers at
// once. The recovery storm is 10-50x steady state — at 500M subscribers
// that is millions of registrations per second against a core sized for
// ~108,000. NGAP overload converts that into RAN-side rejections, and a
// rejected UE retries IMMEDIATELY. The storm does not decay; it
// oscillates against the throttle until something gives.
//
// 5GMM congestion control is the mechanism that actually flattens it.
// The AMF rejects with cause #22 (congestion) and a T3346 back-off
// timer, and the UE is required to stay quiet for its duration
// (§5.3.10.1). The retries are spread over minutes instead of
// milliseconds, and the network converges instead of thrashing.
//
// The distinction is worth stating plainly: NGAP overload asks someone
// else to send less. T3346 tells the UE when to come back. Only the
// second one makes a recovery finish.
//
// # THE BACK-OFF MUST BE RANDOMISED
//
// If every rejected UE gets the same value they all return in the same
// instant and the storm simply repeats one timer later — a thundering
// herd rebuilt on purpose. TS 24.501 §5.3.10 requires the network to
// randomise. Randomising is not a refinement here; a fixed value makes
// the feature useless.
package congestion

import (
	"math/rand/v2"
	"sync/atomic"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Cause5GMM is TS 24.501 Annex A cause #22, "Congestion".
// The UE treats a reject carrying it plus T3346 as "retry after the
// timer", rather than as a permanent failure.
const Cause5GMM uint8 = 22

// Congestion levels. The AMF sets the level from what its own
// saturation surfaces report, so shedding is driven by the same
// measurements that name the binding resource — not by a separate
// guess about load.
type CongestionLevel int32

const (
	// CongestionNone admits everything. The default.
	CongestionNone CongestionLevel = iota
	// CongestionLight sheds a minority — the earliest useful
	// intervention, taken while there is still headroom to recover in.
	CongestionLight
	// CongestionHeavy sheds most new registrations to protect the ones
	// in flight. An admitted procedure that then fails for want of
	// capacity has consumed the capacity twice.
	CongestionHeavy
)

// Controller decides whether to reject a registration with a back-off.
//
// It is deliberately tiny and lock-free on the hot path: the decision
// runs per registration attempt, which is the rate this exists to
// survive. An atomic load and one random draw.
type Controller struct {
	level atomic.Int32

	// Base back-off per level, before randomisation.
	lightBackoff time.Duration
	heavyBackoff time.Duration

	// Shed fractions, 0..1.
	lightShed float64
	heavyShed float64

	// rnd is injectable so tests are deterministic.
	rnd func() float64
}

// New builds a Controller with production defaults:
//
//   - light: shed 25%, back off ~1 minute
//   - heavy: shed 80%, back off ~5 minutes
//
// The heavy back-off is minutes rather than seconds on purpose. The
// point is to spread a recovery storm across a window long enough for
// the core to drain, and a 10-second back-off against a 50x storm just
// re-times the collision.
func New() *Controller {
	return &Controller{
		lightBackoff: config.OperatorDuration("AMF_CONGESTION_LIGHT_BACKOFF"),
		heavyBackoff: config.OperatorDuration("AMF_CONGESTION_HEAVY_BACKOFF"),
		lightShed:    config.OperatorFloat64("AMF_CONGESTION_LIGHT_SHED"),
		heavyShed:    config.OperatorFloat64("AMF_CONGESTION_HEAVY_SHED"),
		rnd:          rand.Float64,
	}
}

// SetLevel updates the shedding level. Safe from any goroutine.
func (c *Controller) SetLevel(l CongestionLevel) { c.level.Store(int32(l)) }

// Level reports the current level.
func (c *Controller) Level() CongestionLevel { return CongestionLevel(c.level.Load()) }

// ShouldReject decides one registration attempt. It returns the
// back-off to signal in T3346 and true when the attempt should be
// rejected with Cause5GMM.
//
// The decision is PER ATTEMPT and random, not a counter or a queue
// position. A deterministic rule (say "reject every 4th") would shed
// the same UEs on every retry — they would never get in, while others
// always would. Randomising makes the wait fair and, more importantly,
// makes each retry an independent trial, which is what actually drains
// the backlog.
func (c *Controller) ShouldReject() (time.Duration, bool) {
	var shed float64
	var base time.Duration
	switch CongestionLevel(c.level.Load()) {
	case CongestionLight:
		shed, base = c.lightShed, c.lightBackoff
	case CongestionHeavy:
		shed, base = c.heavyShed, c.heavyBackoff
	default:
		return 0, false
	}
	if c.rnd() >= shed {
		return 0, false
	}
	return jitter(base, c.rnd), true
}

// jitter spreads a back-off across [0.5x, 1.5x] of its base.
//
// Without this every rejected UE returns at the same instant and the
// storm is rebuilt one timer later — the thundering herd, reconstructed
// deliberately. TS 24.501 §5.3.10 requires the network to randomise for
// exactly this reason.
func jitter(base time.Duration, rnd func() float64) time.Duration {
	if base <= 0 {
		return 0
	}
	f := config.OperatorFloat64("AMF_CONGESTION_JITTER_MIN_FACTOR") +
		rnd()*config.OperatorFloat64("AMF_CONGESTION_JITTER_SPAN")
	return time.Duration(float64(base) * f)
}

// EncodeGPRSTimer2 renders a duration as the TS 24.008 §10.5.7.4
// GPRS Timer 2 octet used by T3346: the top three bits select the
// unit and the low five bits carry the count.
//
//	000  2-second increments   (max 62 s)
//	001  1-minute increments   (max 31 min)
//	010  decihour increments   (6 min each, max ~3 h)
//	111  deactivated
//
// The unit is chosen as the FINEST that can express the value, so a
// 90-second back-off is 2 minutes rather than being rounded to 62
// seconds — under-stating a back-off returns the UE early, which is
// the failure this whole mechanism exists to prevent. Over-stating by
// less than one unit is the safe direction.
func EncodeGPRSTimer2(d time.Duration) uint8 {
	const (
		unit2s             = 0 << 5
		unit1min           = 1 << 5
		unitDeci           = 2 << 5
		deactived          = 7 << 5
		maxCount           = 31
		gprsTimer2Decihour = 6 * time.Minute // TS 24.008 §10.5.7.4: decihour unit.
	)
	if d <= 0 {
		return deactived
	}
	if secs := int(d.Seconds() / 2); secs >= 1 && secs <= maxCount {
		return unit2s | uint8(secs)
	}
	if mins := int((d + time.Minute - 1) / time.Minute); mins >= 1 && mins <= maxCount {
		return unit1min | uint8(mins)
	}
	dh := int((d + gprsTimer2Decihour - 1) / gprsTimer2Decihour)
	if dh < 1 {
		dh = 1
	}
	if dh > maxCount {
		dh = maxCount // saturate rather than wrap into another unit
	}
	return unitDeci | uint8(dh)
}
