// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// drain.go — graceful removal of one AMF replica.
//
// # WHY THIS EXISTS
//
// Scaling an AMF DOWN is not the inverse of scaling it up. A new
// replica starts, leases a pointer, completes NG Setup and quietly
// begins taking work. A departing replica, if it simply exits, kills
// every SCTP association it holds: attached gNBs learn by abort, UEs
// mid-procedure fail and retry, and the retry burst lands precisely
// when the operator was trying to REDUCE load. The autoscaler in
// platform/autoscale will happily decide to scale down; this is what
// makes carrying out that decision safe.
//
// THE SEQUENCE, AND WHY THIS ORDER
//
//  1. Advertise minimum capacity. The gNB's own AMF selection
//     (TS 23.501 §6.3.5) weighs on Relative AMF Capacity, so this is
//     the cheapest possible nudge and it takes effect immediately for
//     UEs the RAN has not yet placed.
//  2. OVERLOAD START. Stops new non-emergency work outright rather
//     than merely making us less attractive. Emergency sessions are
//     still permitted — see overload.go.
//  3. AMF Configuration Update carrying TNL Association To REMOVE.
//     Tells gNBs to stop using this endpoint entirely, so they
//     re-home to the set's other addresses. This is the same IE the
//     elasticity path uses to ADD endpoints (tnlassoc.go); removal is
//     simply the other direction, and it is the piece that turns a
//     kill into a hand-off.
//  4. Wait for in-flight procedures to finish, bounded by a deadline.
//  5. Return. The caller then releases the AMF pointer lease and stops
//     the server.
//
// Steps 1–3 are all best-effort hints to the RAN. None of them is a
// handshake we can rely on, which is why step 4 has a deadline and the
// whole thing is bounded: a gNB that ignores every hint must not be
// able to keep a pod alive indefinitely.
package ngap

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// drainSettleInterval is how often the drain re-checks whether
// in-flight work has finished. Short enough that a quiet AMF exits
// promptly; long enough not to spin.
var drainSettleInterval = config.OperatorDuration("AMF_NGAP_DRAIN_SETTLE_INTERVAL")

// drainQuietFor is how long in-flight must stay at zero before the
// drain calls it done. A single zero reading is not enough: NAS
// procedures arrive in bursts, and a momentary gap between two
// messages of the same registration would otherwise look like quiet.
var drainQuietFor = config.OperatorDuration("AMF_NGAP_DRAIN_QUIET_PERIOD")

// DrainConfig parameterises one drain.
type DrainConfig struct {
	// Endpoints are this AMF's own N2 addresses, withdrawn from
	// connected gNBs via AMF TNL Association To Remove. Empty skips
	// that step — which is correct for a deployment that never
	// advertised them, not a failure.
	Endpoints []netip.Addr

	// Deadline bounds the whole drain. On expiry the drain returns
	// ErrDrainDeadline and the caller proceeds to shut down anyway:
	// overstaying is not an option, because Kubernetes will SIGKILL
	// at the end of terminationGracePeriodSeconds regardless.
	Deadline time.Duration
}

// ErrDrainDeadline means in-flight work had not finished when the
// drain's deadline expired. The caller should shut down regardless —
// it is a report, not a reason to stay.
var ErrDrainDeadline = errors.New("ngap: drain deadline expired with work still in flight")

// InFlight returns the number of NGAP PDUs currently being handled.
func (s *Server) InFlight() int64 { return s.inFlight.Load() }

// Draining reports whether a drain has begun. Handlers can consult it
// to reject new UE-associated work early.
func (s *Server) Draining() bool { return s.draining.Load() }

// Drain performs the graceful hand-off described in the file comment.
//
// Safe to call once; a second call returns immediately. Never returns
// before at least attempting steps 1–3, so a very short deadline still
// gets the RAN told.
func (s *Server) Drain(ctx context.Context, cfg DrainConfig) error {
	if !s.draining.CompareAndSwap(false, true) {
		return nil
	}
	if cfg.Deadline <= 0 {
		cfg.Deadline = config.OperatorDuration("AMF_NGAP_DRAIN_DEADLINE")
	}
	start := time.Now()
	s.log.Info("ngap: drain starting",
		"inFlight", s.InFlight(), "gnbs", s.AssociationCount(),
		"deadline", cfg.Deadline, "endpoints", len(cfg.Endpoints))

	// (1) Make ourselves the least attractive member of the set.
	// Errors are logged, never fatal: every step here is a courtesy to
	// the RAN, and failing the drain because a courtesy failed would
	// turn a graceful exit into the abrupt one we are avoiding.
	if _, err := s.UpdateRelativeCapacity(0); err != nil {
		s.log.Warn("ngap: drain: could not advertise minimum capacity", "err", err)
	}

	// (2) Stop new non-emergency work.
	if _, err := s.StartOverload(); err != nil {
		s.log.Warn("ngap: drain: OVERLOAD START failed", "err", err)
	}

	// (3) Withdraw our N2 endpoints so gNBs re-home off us.
	if len(cfg.Endpoints) > 0 {
		remove := make([]TNLEndpoint, 0, len(cfg.Endpoints))
		for _, ip := range cfg.Endpoints {
			remove = append(remove, TNLEndpoint{IP: ip})
		}
		if n, err := s.AdvertiseTNLAssociations(nil, remove); err != nil {
			s.log.Warn("ngap: drain: could not withdraw N2 endpoints", "err", err)
		} else {
			s.log.Info("ngap: drain: N2 endpoints withdrawn — gNBs re-homing",
				"endpoints", len(remove), "gnbs", n)
		}
	}

	// (4) Wait for in-flight work to finish.
	err := s.waitQuiet(ctx, cfg.Deadline)
	s.log.Info("ngap: drain finished",
		"took", time.Since(start).Round(time.Millisecond),
		"inFlight", s.InFlight(), "timedOut", err != nil)
	return err
}

// waitQuiet blocks until in-flight has been zero for drainQuietFor, the
// deadline expires, or ctx is cancelled.
func (s *Server) waitQuiet(ctx context.Context, deadline time.Duration) error {
	expiry := time.After(deadline)
	tick := time.NewTicker(drainSettleInterval)
	defer tick.Stop()

	var quietSince time.Time
	for {
		select {
		case <-ctx.Done():
			// A cancelled context is the caller giving up on us, which
			// is not a drain failure — report it as the context's own
			// error so the caller can tell the two apart.
			return ctx.Err()
		case <-expiry:
			return ErrDrainDeadline
		case <-tick.C:
			if s.InFlight() > 0 {
				quietSince = time.Time{}
				continue
			}
			if quietSince.IsZero() {
				quietSince = time.Now()
				continue
			}
			if time.Since(quietSince) >= drainQuietFor {
				return nil
			}
		}
	}
}
