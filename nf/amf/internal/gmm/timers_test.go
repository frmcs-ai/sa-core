// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// timers_test.go — pure-handler unit tests for the network-side 5GMM
// supervision timers (T3513 paging retransmit, TS 24.501 §5.6.2.2.1;
// mobile reachable / implicit de-registration, TS 24.501 §5.3.7). The
// fsm.Handler is a pure (State, Event) → Action function, so each
// transition is asserted directly without UDSF / etcd — the same
// split platform/fsm uses for its own handler tests. Scheduler and
// UDSF integration is covered by the nf/amf app-level tests.
package gmm

import (
	"testing"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// timerTestDispatcher builds a Dispatcher with just enough Config for
// the pure handler paths under test (no I/O members are touched).
func timerTestDispatcher() *Dispatcher {
	return &Dispatcher{cfg: Config{}}
}

// registeredUE returns a REGISTERED UECtx with the identity fields
// the paging path reads (origin gNB + 5G-TMSI).
func registeredUE() *UECtx {
	return &UECtx{
		State:          UEStateRegistered,
		AMFUENGAPID:    42,
		RANUENGAPID:    7,
		GNBGlobalIDHex: "aabbcc",
		SUPI:           "imsi-202839000000001",
		GUTITMSI:       []byte{0xde, 0xad, 0xbe, 0xef},
		AllowedNssaiJSON: `{"allowedNssaiList":[{"accessType":"3GPP_ACCESS",` +
			`"allowedSnssaiList":[{"allowedSnssai":{"sst":1,"sd":"010203"}}]}]}`,
	}
}

// findTimer returns the TimerOp with the given ID, or nil.
func findTimer(ops []fsm.TimerOp, id string) *fsm.TimerOp {
	for i := range ops {
		if ops[i].ID == id {
			return &ops[i]
		}
	}
	return nil
}

// --- T3513 (paging retransmit, TS 24.501 §5.6.2.2.1) ---

// TestPagingStarted_ArmsT3513 — arm-on-send: the paging-started event
// on a REGISTERED UE arms T3513 with the spec constant and resets the
// persisted retransmit counter.
func TestPagingStarted_ArmsT3513(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.PagingRetransmits = 3 // stale leftover from an earlier round

	act := d.handle(u, fsm.Event{Type: internalEventPagingStarted})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if !next.PagingPending {
		t.Fatalf("PagingPending=false, want true")
	}
	if next.PagingRetransmits != 0 {
		t.Fatalf("PagingRetransmits=%d, want 0", next.PagingRetransmits)
	}
	op := findTimer(act.Timers, TimerT3513)
	if op == nil {
		t.Fatalf("no T3513 TimerOp in %+v", act.Timers)
	}
	if op.Cancel {
		t.Fatalf("T3513 op is a Cancel, want arm")
	}
	if op.After != timers.T3513 {
		t.Fatalf("T3513 After=%v, want %v (infra/timers constant)", op.After, timers.T3513)
	}
	if op.OnFire.Type != EventT3513Expired {
		t.Fatalf("T3513 OnFire=%d, want EventT3513Expired", op.OnFire.Type)
	}
}

// TestPagingStarted_IgnoredWhenNotRegistered — paging supervision only
// applies to a REGISTERED UE; anything else must not mutate state or
// arm timers.
func TestPagingStarted_IgnoredWhenNotRegistered(t *testing.T) {
	d := timerTestDispatcher()
	for _, st := range []UEState{UEStateUnknown, UEStateAuthPending, UEStateRegistrationRejected} {
		act := d.handle(&UECtx{State: st}, fsm.Event{Type: internalEventPagingStarted})
		if act.Next != nil || len(act.Timers) != 0 {
			t.Fatalf("state %s: got Action %+v, want zero Action", st, act)
		}
	}
}

// TestT3513Expiry_RetransmitsAndRearms — an expiry below the bound
// increments the persisted counter, re-arms T3513, and asks the
// follow-up to reinitiate paging with the UE's stored identity.
func TestT3513Expiry_RetransmitsAndRearms(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.PagingPending = true
	u.PagingRetransmits = 1

	act := d.handle(u, fsm.Event{Type: EventT3513Expired})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.PagingRetransmits != 2 {
		t.Fatalf("PagingRetransmits=%d, want 2", next.PagingRetransmits)
	}
	if !next.PagingPending {
		t.Fatalf("PagingPending cleared on a non-final expiry")
	}
	op := findTimer(act.Timers, TimerT3513)
	if op == nil || op.Cancel || op.After != timers.T3513 {
		t.Fatalf("T3513 not re-armed: %+v", act.Timers)
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok {
		t.Fatalf("Reply is %T, want timerFollowUp", act.Reply)
	}
	if !fu.repage {
		t.Fatalf("follow-up repage=false, want true")
	}
	if fu.gnbGlobalIDHex != u.GNBGlobalIDHex {
		t.Fatalf("follow-up gNB=%q, want %q", fu.gnbGlobalIDHex, u.GNBGlobalIDHex)
	}
	if string(fu.fiveGTMSI) != string(u.GUTITMSI) {
		t.Fatalf("follow-up 5G-TMSI=% x, want % x", fu.fiveGTMSI, u.GUTITMSI)
	}
}

// TestT3513Expiry_AbortsAfterMaxRetransmits — retransmit-then-abort:
// once NASMaxRetransmit rounds are exhausted the AMF stops paging (no
// re-arm, no re-page follow-up) and clears the pending flag.
func TestT3513Expiry_AbortsAfterMaxRetransmits(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.PagingPending = true
	u.PagingRetransmits = uint8(timers.NASMaxRetransmit)

	act := d.handle(u, fsm.Event{Type: EventT3513Expired})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.PagingPending {
		t.Fatalf("PagingPending=true after final expiry, want false")
	}
	if next.PagingRetransmits != 0 {
		t.Fatalf("PagingRetransmits=%d after abort, want 0", next.PagingRetransmits)
	}
	if len(act.Timers) != 0 {
		t.Fatalf("timers emitted on abort: %+v", act.Timers)
	}
	if act.Reply != nil {
		t.Fatalf("follow-up emitted on abort: %+v", act.Reply)
	}
}

// TestT3513Expiry_StaleFireTolerated — the scheduler's Cancel is
// best-effort, so an expiry can arrive after the UE already responded
// (PagingPending cleared) or after the record was tombstoned (Initial
// state). Both must be complete no-ops.
func TestT3513Expiry_StaleFireTolerated(t *testing.T) {
	d := timerTestDispatcher()

	responded := registeredUE() // PagingPending already cleared
	act := d.handle(responded, fsm.Event{Type: EventT3513Expired})
	if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
		t.Fatalf("stale fire (UE responded) mutated state: %+v", act)
	}

	gone := &UECtx{State: UEStateUnknown} // record tombstoned → Initial
	act = d.handle(gone, fsm.Event{Type: EventT3513Expired})
	if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
		t.Fatalf("stale fire (UE gone) mutated state: %+v", act)
	}
}

// TestUplinkActivity_StopsPagingAndReachability — cancel-on-response:
// an integrity-checked uplink (Service Request → advance-counters)
// cancels T3513 + mobile reachable + implicit dereg and clears the
// flags (TS 24.501 §5.6.2.2.1 / §5.3.7 stop conditions).
func TestUplinkActivity_StopsPagingAndReachability(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.PagingPending = true
	u.PagingRetransmits = 2
	u.CMIdle = true

	act := d.handle(u, fsm.Event{
		Type: internalEventAdvanceCounters,
		Data: map[string]any{"ulCount": uint32(5), "dlCount": uint32(6)},
	})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.PagingPending || next.CMIdle || next.PagingRetransmits != 0 {
		t.Fatalf("flags not cleared: pending=%v cmIdle=%v retrans=%d",
			next.PagingPending, next.CMIdle, next.PagingRetransmits)
	}
	for _, id := range []string{TimerT3513, TimerMobileReachable, TimerImplicitDereg} {
		op := findTimer(act.Timers, id)
		if op == nil || !op.Cancel {
			t.Fatalf("no Cancel op for %s in %+v", id, act.Timers)
		}
	}
	// Counters still advance as before.
	if next.ULCount != 5 || next.DLCount != 6 {
		t.Fatalf("counters=%d/%d, want 5/6", next.ULCount, next.DLCount)
	}
}

// TestUplinkActivity_NoTimerOpsWhenNothingArmed — a plain uplink from
// a UE with no supervision in flight must not emit TimerOps (a
// nil-scheduler deployment would otherwise fail every Service
// Request with ErrSchedulerRequired).
func TestUplinkActivity_NoTimerOpsWhenNothingArmed(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{
		Type: internalEventAdvanceCounters,
		Data: map[string]any{"ulCount": uint32(1)},
	})
	if len(act.Timers) != 0 {
		t.Fatalf("TimerOps emitted with nothing armed: %+v", act.Timers)
	}
}

// --- mobile reachable / implicit de-registration (TS 24.501 §5.3.7) ---

// TestConnRelease_ArmsMobileReachable — releasing the NAS signalling
// connection marks the UE CM-IDLE and arms the mobile reachable timer
// with the infra/timers constant.
func TestConnRelease_ArmsMobileReachable(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{Type: internalEventNASConnRelease})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if !next.CMIdle {
		t.Fatalf("CMIdle=false, want true")
	}
	op := findTimer(act.Timers, TimerMobileReachable)
	if op == nil || op.Cancel {
		t.Fatalf("mobile reachable not armed: %+v", act.Timers)
	}
	if op.After != timers.MobileReachable {
		t.Fatalf("After=%v, want %v (infra/timers constant)", op.After, timers.MobileReachable)
	}
	if op.OnFire.Type != EventMobileReachableExpired {
		t.Fatalf("OnFire=%d, want EventMobileReachableExpired", op.OnFire.Type)
	}
}

// TestConnRelease_IgnoredWhenNotRegistered — a UE that dropped
// mid-registration is not supervised for reachability.
func TestConnRelease_IgnoredWhenNotRegistered(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(&UECtx{State: UEStateSecModePending}, fsm.Event{Type: internalEventNASConnRelease})
	if act.Next != nil || len(act.Timers) != 0 {
		t.Fatalf("got Action %+v, want zero Action", act)
	}
}

// TestMobileReachableExpiry_StopsPagingArmsImplicitDereg — first
// expiry stops paging (cancel T3513, clear pending) and starts the
// implicit de-registration timer.
func TestMobileReachableExpiry_StopsPagingArmsImplicitDereg(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.CMIdle = true
	u.PagingPending = true
	u.PagingRetransmits = 2

	act := d.handle(u, fsm.Event{Type: EventMobileReachableExpired})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.PagingPending || next.PagingRetransmits != 0 {
		t.Fatalf("paging not stopped: pending=%v retrans=%d",
			next.PagingPending, next.PagingRetransmits)
	}
	if !next.CMIdle {
		t.Fatalf("CMIdle cleared by mobile-reachable expiry, want kept")
	}
	if op := findTimer(act.Timers, TimerT3513); op == nil || !op.Cancel {
		t.Fatalf("T3513 not cancelled: %+v", act.Timers)
	}
	op := findTimer(act.Timers, TimerImplicitDereg)
	if op == nil || op.Cancel {
		t.Fatalf("implicit dereg not armed: %+v", act.Timers)
	}
	if op.After != timers.ImplicitDereg {
		t.Fatalf("After=%v, want %v (infra/timers constant)", op.After, timers.ImplicitDereg)
	}
	if op.OnFire.Type != EventImplicitDeregExpired {
		t.Fatalf("OnFire=%d, want EventImplicitDeregExpired", op.OnFire.Type)
	}
}

// TestMobileReachableExpiry_StaleFireTolerated — a NAS connection
// came back (CMIdle cleared) before a racing fire landed: no-op.
func TestMobileReachableExpiry_StaleFireTolerated(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{Type: EventMobileReachableExpired})
	if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
		t.Fatalf("stale fire mutated state: %+v", act)
	}
}

// TestImplicitDeregExpiry_TombstonesUE — the implicit de-registration
// expiry deletes the UE record (fsm.Tombstone) and hands the SBI
// cleanup payload (SUPI, PDU sessions, S-NSSAIs) to the follow-up.
func TestImplicitDeregExpiry_TombstonesUE(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.CMIdle = true
	u.PDUSessions = []PDUSessionRef{{PDUSessionID: 5, SmContextRef: "ref-5", DNN: "internet"}}

	act := d.handle(u, fsm.Event{Type: EventImplicitDeregExpired})

	if act.Next != fsm.Tombstone {
		t.Fatalf("Next=%v, want fsm.Tombstone", act.Next)
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok {
		t.Fatalf("Reply is %T, want timerFollowUp", act.Reply)
	}
	if !fu.implicitDereg {
		t.Fatalf("follow-up implicitDereg=false, want true")
	}
	if fu.supi != u.SUPI {
		t.Fatalf("follow-up supi=%q, want %q", fu.supi, u.SUPI)
	}
	if len(fu.pduSessions) != 1 || fu.pduSessions[0].SmContextRef != "ref-5" {
		t.Fatalf("follow-up pduSessions=%+v, want the UE's sessions", fu.pduSessions)
	}
	if len(fu.snssais) == 0 {
		t.Fatalf("follow-up snssais empty, want candidate S-NSSAIs for the NSAC DECREASE")
	}
}

// TestImplicitDeregExpiry_StaleFireTolerated — the UE contacted the
// network (CMIdle cleared) before a racing fire landed: the record
// must NOT be tombstoned.
func TestImplicitDeregExpiry_StaleFireTolerated(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{Type: EventImplicitDeregExpired})
	if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
		t.Fatalf("stale fire mutated state: %+v", act)
	}
}
