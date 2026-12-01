// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// anrelease_test.go — pure-handler unit tests for the AN Release FSM
// (TS 23.502 §4.2.6, TS 38.413 §8.3.2/§8.3.3). Same split as
// timers_test.go / handover_test.go: the fsm.Handler is a pure
// (State, Event) → Action function, so every transition and timer op
// is asserted directly without UDSF / etcd.
package gmm

import (
	"testing"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// releasingUE runs handleANReleaseStarted over registeredUE and
// returns the persisted in-flight-release state.
func releasingUE(t *testing.T, d *Dispatcher) *UECtx {
	t.Helper()
	act := d.handle(registeredUE(), fsm.Event{Type: internalEventANReleaseStarted})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	return next
}

// TestANReleaseStarted_ArmsGuard — the release request persists the
// ANReleasing flag and arms the TWaitUECtxRelease guard BEFORE any
// I/O toward SMF/RAN happens (persist-before-send).
func TestANReleaseStarted_ArmsGuard(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{Type: internalEventANReleaseStarted})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if !next.ANReleasing {
		t.Fatal("ANReleasing should be set")
	}
	if next.CMIdle {
		t.Fatal("CMIdle must not flip before the RELEASE COMPLETE (TS 23.502 §4.2.6 step 7)")
	}
	op := findTimer(act.Timers, TimerTWaitUECtxRelease)
	if op == nil {
		t.Fatal("TWaitUECtxRelease should be armed")
	}
	if op.After != timers.TWaitUECtxRelease {
		t.Fatalf("guard duration = %v, want %v", op.After, timers.TWaitUECtxRelease)
	}
	if op.OnFire.Type != EventANReleaseGuardExpired {
		t.Fatalf("guard OnFire = %d, want EventANReleaseGuardExpired", op.OnFire.Type)
	}
}

// TestANReleaseStarted_RefusedDuringHandover — the handover release
// leg owns the UE context; a concurrent AN release trigger no-ops.
func TestANReleaseStarted_RefusedDuringHandover(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.HandoverPhase = HOPhasePreparing

	act := d.handle(u, fsm.Event{Type: internalEventANReleaseStarted})
	if act.Next != nil {
		t.Fatal("AN release must not start while a handover is in flight")
	}
}

// TestANReleaseComplete_CMIdleAndMobileReachable — the RELEASE
// COMPLETE flips the UE to CM-IDLE, arms the mobile reachable timer
// (TS 24.501 §5.3.7) and stops the guard.
func TestANReleaseComplete_CMIdleAndMobileReachable(t *testing.T) {
	d := timerTestDispatcher()
	u := releasingUE(t, d)

	act := d.handle(u, fsm.Event{Type: internalEventANReleaseComplete})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.ANReleasing {
		t.Fatal("ANReleasing should clear on complete")
	}
	if !next.CMIdle {
		t.Fatal("UE should be CM-IDLE after the RELEASE COMPLETE")
	}
	guard := findTimer(act.Timers, TimerTWaitUECtxRelease)
	if guard == nil || !guard.Cancel {
		t.Fatal("TWaitUECtxRelease should be cancelled")
	}
	mr := findTimer(act.Timers, TimerMobileReachable)
	if mr == nil || mr.Cancel {
		t.Fatal("mobile reachable timer should be armed (TS 24.501 §5.3.7)")
	}
	if mr.After != timers.MobileReachable {
		t.Fatalf("mobile reachable duration = %v, want %v", mr.After, timers.MobileReachable)
	}
	if mr.OnFire.Type != EventMobileReachableExpired {
		t.Fatalf("mobile reachable OnFire = %d, want EventMobileReachableExpired", mr.OnFire.Type)
	}
}

// TestANReleaseComplete_StaleNoOp — a RELEASE COMPLETE with no AN
// release in flight (e.g. a cancelled handover's target release) must
// not flip a connected UE to CM-IDLE.
func TestANReleaseComplete_StaleNoOp(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{Type: internalEventANReleaseComplete})
	if act.Next != nil {
		t.Fatal("complete without an in-flight AN release must no-op")
	}
}

// TestANReleaseGuardExpiry — a lost RELEASE COMPLETE cannot leave the
// UE half-connected: the guard performs the identical CM-IDLE
// transition locally. A stale fire (COMPLETE won the race) no-ops.
func TestANReleaseGuardExpiry(t *testing.T) {
	d := timerTestDispatcher()
	u := releasingUE(t, d)

	act := d.handle(u, fsm.Event{Type: EventANReleaseGuardExpired})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.ANReleasing || !next.CMIdle {
		t.Fatal("guard expiry should locally complete the release (CM-IDLE)")
	}
	if findTimer(act.Timers, TimerMobileReachable) == nil {
		t.Fatal("guard expiry should still arm the mobile reachable timer")
	}

	// Stale fire after the complete already ran.
	stale := d.handle(next, fsm.Event{Type: EventANReleaseGuardExpired})
	if stale.Next != nil {
		t.Fatal("stale guard fire must no-op")
	}
}

// TestANRelease_SurvivesCodecRoundTrip — the in-flight release state
// round-trips through the UDSF codec (pod-restart survivability, same
// proof shape as TestHandover_SurvivesPodRestart).
func TestANRelease_SurvivesCodecRoundTrip(t *testing.T) {
	d := timerTestDispatcher()
	u := releasingUE(t, d)

	raw, err := (Codec{}).Marshal(u)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	st, err := (Codec{}).Unmarshal(raw)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	restored := st.(*UECtx)
	if !restored.ANReleasing {
		t.Fatal("ANReleasing lost across the codec round-trip")
	}

	act := d.handle(restored, fsm.Event{Type: internalEventANReleaseComplete})
	next, ok := act.Next.(*UECtx)
	if !ok || !next.CMIdle {
		t.Fatal("restored release should still complete to CM-IDLE")
	}
}
