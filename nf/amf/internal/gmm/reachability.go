// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Reachability supervision as DERIVED timers.
//
// # THE PROBLEM THIS SOLVES
//
// MOBILE-REACHABLE is armed for every registered UE whose NAS
// signalling connection was released, and runs for the best part of an
// hour (TS 24.501 §5.3.7). Two consequences at 500M:
//
//   - the armed POPULATION is the subscriber population, ~350M;
//   - the arm/cancel RATE follows idle↔connected transitions, which is
//     Service Request — the highest-rate procedure in the network.
//
// A durable timer substrate writes one record per arm and deletes one
// per cancel. So persisting this timer means several million extra
// writes per second to the state tier — measured in
// docs/TIMER-INFRASTRUCTURE-AUDIT.md §5 as the single largest write
// load in the core, and roughly a tripling of the store's sizing.
//
// # WHY IT DOES NOT NEED TO BE PERSISTED
//
// Because the deadline is not independent information. The AMF already
// persists the UE context on the same transition, and that record now
// carries the anchor the deadline is computed from:
//
//	mobile reachable   CMIdleSince + timers.MobileReachable
//	implicit dereg     MRExpiredAt + timers.ImplicitDereg
//
// Writing a timer record alongside it stores the same fact twice, and
// pays a per-transition write for the privilege.
//
// So the wheel is told these IDs are DERIVED: it arms them in memory,
// never writes them, and rebuilds them at recovery by calling
// RederiveReachability, which walks the UE contexts.
//
// # THE COST, HONESTLY
//
// Recovery becomes a scan of the UE-context storage instead of a scan
// of the timer storage. That is not a new cost — it is the SAME shape
// of scan, against a storage of the same order, replacing the one the
// durable path was already doing. What it removes is the steady-state
// write rate, which is the expensive part. What it adds is a
// dependency: reachability recovery is now only as good as the UE
// context, which is exactly the record whose loss would make the timer
// meaningless anyway.

// isReachabilityTimer reports whether a timer ID is derived from the UE
// context rather than persisted in its own right.
func isReachabilityTimer(timerID string) bool {
	return timerID == TimerMobileReachable || timerID == TimerImplicitDereg
}

// IsDerivedTimer is the predicate handed to timerwheel.Config.IsDerived.
func IsDerivedTimer(timerID string) bool { return isReachabilityTimer(timerID) }

// RecordLister is the slice of platform/state.Client the rederiver
// needs. An interface so the walk is testable without a UDSF; the
// element type is the state package's own so *state.Client satisfies
// it directly and no adapter has to exist.
type RecordLister interface {
	ListRecords(ctx context.Context, realm, storage string) ([]state.ListedRecord, error)
}

// ArmAt arms one derived timer at an absolute deadline, reporting
// whether this instance owns it. Mirrors timerwheel.DerivedArmFunc so
// the wheel can hand its own closure straight in.
type ArmAt func(entityKey, timerID string, deadline time.Time, ev fsm.Event) bool

// RederiveReachability rebuilds the reachability timers from the UE
// contexts this instance owns. Returns how many were armed.
//
// Ownership is the arm function's business, not this walk's: it is
// handed every candidate and answers. That keeps the sharding rule in
// one place — the wheel — rather than duplicated into the NF.
func RederiveReachability(ctx context.Context, lister RecordLister, arm ArmAt) (int, error) {
	if lister == nil || arm == nil {
		return 0, nil
	}
	recs, err := lister.ListRecords(ctx, "amf", "ue-ctx")
	if err != nil {
		return 0, fmt.Errorf("gmm: list UE contexts: %w", err)
	}
	n := 0
	for _, rec := range recs {
		var u UECtx
		if json.Unmarshal(rec.Body, &u) != nil {
			// A malformed record must not stop the recovery: the other
			// UEs' supervision is worth more than this one's.
			continue
		}
		id, deadline, ok := reachabilityTimerFor(&u)
		if !ok {
			continue
		}
		if arm(rec.RecordID, id, deadline, fsm.Event{Type: eventForReachability(id)}) {
			n++
		}
	}
	return n, nil
}

// reachabilityTimerFor computes which reachability timer a UE context
// implies, and when it is due.
//
// Returns ok=false for any UE that should not be supervised: not
// registered, not CM-IDLE, or CM-IDLE without an anchor — the last
// being a context written before CMIdleSince existed. Refusing to guess
// is deliberate: inventing an anchor would either de-register a UE
// early or supervise it forever, and both are worse than letting the
// next NAS release re-arm it properly.
func reachabilityTimerFor(u *UECtx) (timerID string, deadline time.Time, ok bool) {
	if u == nil || u.State != UEStateRegistered || !u.CMIdle {
		return "", time.Time{}, false
	}
	// The implicit de-registration phase takes precedence: once the
	// mobile reachable timer has expired, that is the timer in flight.
	if !u.MRExpiredAt.IsZero() {
		return TimerImplicitDereg, u.MRExpiredAt.Add(timers.ImplicitDereg), true
	}
	if u.CMIdleSince.IsZero() {
		return "", time.Time{}, false
	}
	return TimerMobileReachable, u.CMIdleSince.Add(timers.MobileReachable), true
}

func eventForReachability(timerID string) int {
	if timerID == TimerImplicitDereg {
		return EventImplicitDeregExpired
	}
	return EventMobileReachableExpired
}
