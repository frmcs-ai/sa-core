// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// handover_test.go — pure-handler unit tests for the N2-handover FSM
// (TS 38.413 §8.4, TS 23.502 §4.9.1.3). Same split as timers_test.go /
// netinit_test.go: the fsm.Handler is a pure (State, Event) → Action
// function, so every transition, timer op and follow-up is asserted
// directly without UDSF / etcd. Pod-restart survivability is exercised
// by round-tripping the UECtx through the UDSF codec between steps.
package gmm

import (
	"bytes"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

const (
	hoSourceGnb = "aabbcc00"
	hoTargetGnb = "ddeeff00"
)

// hoRegisteredUE returns a REGISTERED UE on the source gNB with a
// KAMF (needed for the {NH, NCC} chain) and one PDU session carrying
// a recorded establishment-time N2 setup transfer.
func hoRegisteredUE() *UECtx {
	u := registeredUE()
	u.GNBGlobalIDHex = hoSourceGnb
	u.KAMF = bytes.Repeat([]byte{0x4b}, 32)
	u.ULCount = 7
	u.IntAlgID = 2
	u.EncAlgID = 1
	u.PDUSessions = []PDUSessionRef{{
		PDUSessionID:    5,
		SmContextRef:    "ref-5",
		DNN:             "internet",
		SST:             1,
		SD:              []byte{0x01, 0x02, 0x03},
		N2SetupTransfer: []byte{0xa1, 0xa2, 0xa3},
	}}
	return u
}

// hoPrepareEvent is the internal event DispatchHandoverRequired emits.
func hoPrepareEvent() fsm.Event {
	return fsm.Event{
		Type: internalEventHOPrepare,
		Data: map[string]any{
			"targetGnbIdHex": hoTargetGnb,
			"container":      []byte{0xc0, 0xc1},
			"psis":           []int{5},
		},
	}
}

// preparingUE runs handleHOPrepare over hoRegisteredUE and returns the
// persisted PREPARING state.
func preparingUE(t *testing.T, d *Dispatcher) *UECtx {
	t.Helper()
	act := d.handle(hoRegisteredUE(), hoPrepareEvent())
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	return next
}

// executingUE advances preparingUE through handleHOExecute.
func executingUE(t *testing.T, d *Dispatcher) *UECtx {
	t.Helper()
	act := d.handle(preparingUE(t, d), fsm.Event{
		Type: internalEventHOExecute,
		Data: map[string]any{
			"targetRanUeNgapId": int64(9001),
			"admitted":          []HOAdmittedSession{{PDUSessionID: 5, N2SmInfo: []byte{0xd1}}},
		},
	})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	return next
}

// TestNHChain_FirstDerivationPinned pins the {NH, NCC} chain against a
// manual TS 33.501 §A.9 + §A.10 computation: the first handover
// anchors on the initial KgNB (ConvA9 over the UL NAS COUNT), then
// NH = KDF(KAMF, 0x6F || SYNC-input || 0x0020) and NCC increments.
func TestNHChain_FirstDerivationPinned(t *testing.T) {
	u := hoRegisteredUE()
	ncc, nh, err := nextNHChain(u)
	if err != nil {
		t.Fatalf("nextNHChain: %v", err)
	}
	if ncc != 1 {
		t.Fatalf("NCC=%d, want 1 (incremented from 0)", ncc)
	}
	kgnb, err := mmt_crypto.ConvA9(u.KAMF, u.ULCount, 1)
	if err != nil {
		t.Fatalf("ConvA9: %v", err)
	}
	s := append([]byte{0x6F}, kgnb...)
	s = append(s, 0x00, 0x20)
	want := mmt_crypto.KDF(u.KAMF, s)
	if !bytes.Equal(nh, want) {
		t.Fatalf("NH = %x, want the §A.10 derivation %x", nh, want)
	}

	// Second handover: SYNC-input is the previous NH, NCC keeps
	// incrementing (3-bit wrap).
	u.NCC, u.NH = ncc, nh
	ncc2, nh2, err := nextNHChain(u)
	if err != nil {
		t.Fatalf("nextNHChain(2): %v", err)
	}
	if ncc2 != 2 {
		t.Fatalf("second NCC=%d, want 2", ncc2)
	}
	s2 := append([]byte{0x6F}, nh...)
	s2 = append(s2, 0x00, 0x20)
	if !bytes.Equal(nh2, mmt_crypto.KDF(u.KAMF, s2)) {
		t.Fatalf("second NH not chained off the previous NH")
	}
	// 3-bit wrap: NCC 7 → 0 (TS 38.413 §9.3.1.88 INTEGER (0..7)).
	u.NCC, u.NH = 7, nh2
	ncc3, _, err := nextNHChain(u)
	if err != nil {
		t.Fatalf("nextNHChain(3): %v", err)
	}
	if ncc3 != 0 {
		t.Fatalf("NCC after 7 = %d, want 0 (3-bit wrap)", ncc3)
	}
}

// TestHOPrepare_ArmsTHandoverPrep — send+arm: the validated HANDOVER
// REQUIRED persists PREPARING (source/target, transparent container,
// PDU sessions, fresh {NH, NCC}) and arms THandoverPrep with the
// infra/timers constant, all BEFORE any I/O toward the target.
func TestHOPrepare_ArmsTHandoverPrep(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(hoRegisteredUE(), hoPrepareEvent())

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.HandoverPhase != HOPhasePreparing {
		t.Fatalf("phase=%q, want PREPARING", next.HandoverPhase)
	}
	if next.HOSourceGnbIDHex != hoSourceGnb || next.HOTargetGnbIDHex != hoTargetGnb {
		t.Fatalf("source/target = %s/%s", next.HOSourceGnbIDHex, next.HOTargetGnbIDHex)
	}
	if next.HOSourceRANUENGAPID != 7 {
		t.Fatalf("HOSourceRANUENGAPID=%d, want 7", next.HOSourceRANUENGAPID)
	}
	if !bytes.Equal(next.HOSourceToTargetContainer, []byte{0xc0, 0xc1}) {
		t.Fatalf("container not persisted: % x", next.HOSourceToTargetContainer)
	}
	if len(next.HOPDUSessionIDs) != 1 || next.HOPDUSessionIDs[0] != 5 {
		t.Fatalf("HOPDUSessionIDs=%v, want [5]", next.HOPDUSessionIDs)
	}
	if next.NCC != 1 || len(next.NH) != 32 {
		t.Fatalf("NH chain not advanced: NCC=%d NH=%d bytes", next.NCC, len(next.NH))
	}
	op := findTimer(act.Timers, TimerTHandoverPrep)
	if op == nil || op.Cancel {
		t.Fatalf("THandoverPrep not armed: %+v", act.Timers)
	}
	if op.After != timers.THandoverPrep {
		t.Fatalf("THandoverPrep After=%v, want %v (infra/timers constant)", op.After, timers.THandoverPrep)
	}
	if op.OnFire.Type != EventTHandoverPrepExpired {
		t.Fatalf("OnFire=%d, want EventTHandoverPrepExpired", op.OnFire.Type)
	}

	// The reply carries what the NGAP layer needs for the HANDOVER
	// REQUEST: {NH, NCC}, sessions with the recorded §9.3.4.1 blobs,
	// selected algorithm IDs.
	pr, ok := act.Reply.(hoPrepReply)
	if !ok {
		t.Fatalf("Reply is %T, want hoPrepReply", act.Reply)
	}
	if pr.result.NCC != next.NCC || !bytes.Equal(pr.result.NH, next.NH) {
		t.Fatalf("reply {NH, NCC} differs from the persisted pair")
	}
	if len(pr.result.Sessions) != 1 || pr.result.Sessions[0].PDUSessionID != 5 {
		t.Fatalf("reply sessions=%+v", pr.result.Sessions)
	}
	if !bytes.Equal(pr.result.Sessions[0].Transfer, []byte{0xa1, 0xa2, 0xa3}) {
		t.Fatalf("reply session transfer=% x", pr.result.Sessions[0].Transfer)
	}
	if pr.result.IntAlgID != 2 || pr.result.EncAlgID != 1 {
		t.Fatalf("reply algs=%d/%d, want 2/1", pr.result.IntAlgID, pr.result.EncAlgID)
	}
}

// TestHOPrepare_IgnoredWhenInvalid — only a REGISTERED UE with no
// handover in flight enters preparation (TS 38.413 §8.4.1.1: "There
// is only one Handover Preparation procedure ongoing at the same time
// for a certain UE").
func TestHOPrepare_IgnoredWhenInvalid(t *testing.T) {
	d := timerTestDispatcher()
	inFlight := hoRegisteredUE()
	inFlight.HandoverPhase = HOPhasePreparing
	for _, u := range []*UECtx{{State: UEStateAuthPending}, inFlight} {
		act := d.handle(u, hoPrepareEvent())
		if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
			t.Fatalf("state %s phase %q: got Action %+v, want zero Action", u.State, u.HandoverPhase, act)
		}
	}
}

// TestHOExecute_CancelsPrepArmsRelocOverall — the target's HANDOVER
// REQUEST ACKNOWLEDGE stops THandoverPrep and arms TRelocOverall
// (TS 38.413 §8.4.2.2), recording the target RAN-UE-NGAP-ID and the
// admitted sessions.
func TestHOExecute_CancelsPrepArmsRelocOverall(t *testing.T) {
	d := timerTestDispatcher()
	next := executingUE(t, d)
	if next.HandoverPhase != HOPhaseExecuting {
		t.Fatalf("phase=%q, want EXECUTING", next.HandoverPhase)
	}
	if next.HOTargetRANUENGAPID != 9001 {
		t.Fatalf("HOTargetRANUENGAPID=%d, want 9001", next.HOTargetRANUENGAPID)
	}
	if len(next.HOAdmitted) != 1 || next.HOAdmitted[0].PDUSessionID != 5 {
		t.Fatalf("HOAdmitted=%+v", next.HOAdmitted)
	}
	// The UE still points at the source until NOTIFY.
	if next.GNBGlobalIDHex != hoSourceGnb || next.RANUENGAPID != 7 {
		t.Fatalf("UE flipped before NOTIFY: gnb=%s ran=%d", next.GNBGlobalIDHex, next.RANUENGAPID)
	}

	act := d.handle(preparingUE(t, d), fsm.Event{
		Type: internalEventHOExecute,
		Data: map[string]any{"targetRanUeNgapId": int64(9001)},
	})
	if op := findTimer(act.Timers, TimerTHandoverPrep); op == nil || !op.Cancel {
		t.Fatalf("THandoverPrep not cancelled: %+v", act.Timers)
	}
	op := findTimer(act.Timers, TimerTRelocOverall)
	if op == nil || op.Cancel || op.After != timers.TRelocOverall {
		t.Fatalf("TRelocOverall not armed with the infra/timers constant: %+v", act.Timers)
	}
	if op.OnFire.Type != EventTRelocOverallExpired {
		t.Fatalf("OnFire=%d, want EventTRelocOverallExpired", op.OnFire.Type)
	}
}

// TestHONotifySwitch — HANDOVER NOTIFY flips the UECtx to the target
// gNB (new RAN-UE-NGAP-ID association, TS 38.413 §8.4.3.2), stops
// TRelocOverall and arms TWaitUECtxRelease for the source release
// (§8.3.3.2).
func TestHONotifySwitch(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(executingUE(t, d), fsm.Event{
		Type: internalEventHONotifySwitch,
		Data: map[string]any{"targetRanUeNgapId": int64(9001)},
	})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.HandoverPhase != HOPhaseReleasingSource {
		t.Fatalf("phase=%q, want RELEASING-SOURCE", next.HandoverPhase)
	}
	if next.GNBGlobalIDHex != hoTargetGnb || next.RANUENGAPID != 9001 {
		t.Fatalf("UE not switched: gnb=%s ran=%d", next.GNBGlobalIDHex, next.RANUENGAPID)
	}
	if next.HOSourceGnbIDHex != hoSourceGnb || next.HOSourceRANUENGAPID != 7 {
		t.Fatalf("source identity lost before release complete")
	}
	if op := findTimer(act.Timers, TimerTRelocOverall); op == nil || !op.Cancel {
		t.Fatalf("TRelocOverall not cancelled: %+v", act.Timers)
	}
	op := findTimer(act.Timers, TimerTWaitUECtxRelease)
	if op == nil || op.Cancel || op.After != timers.TWaitUECtxRelease {
		t.Fatalf("TWaitUECtxRelease not armed with the infra/timers constant: %+v", act.Timers)
	}
	if op.OnFire.Type != EventTWaitUECtxReleaseExpired {
		t.Fatalf("OnFire=%d, want EventTWaitUECtxReleaseExpired", op.OnFire.Type)
	}
}

// TestHOSourceReleased — UE CONTEXT RELEASE COMPLETE closes the
// handover: bookkeeping cleared, TWaitUECtxRelease stopped, the UE
// stays on the target.
func TestHOSourceReleased(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(executingUE(t, d), fsm.Event{
		Type: internalEventHONotifySwitch,
		Data: map[string]any{"targetRanUeNgapId": int64(9001)},
	})
	releasing := act.Next.(*UECtx)

	act = d.handle(releasing, fsm.Event{Type: internalEventHOSourceReleased})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.HandoverPhase != HOPhaseNone || next.HOSourceGnbIDHex != "" || next.HOAdmitted != nil {
		t.Fatalf("handover bookkeeping not cleared: %+v", next)
	}
	if next.GNBGlobalIDHex != hoTargetGnb || next.RANUENGAPID != 9001 {
		t.Fatalf("UE lost the target binding on close")
	}
	// The {NH, NCC} chain persists across handovers (TS 33.501
	// §6.9.2.3.3 — an NH is never reused).
	if next.NCC != 1 || len(next.NH) != 32 {
		t.Fatalf("NH chain cleared on close: NCC=%d", next.NCC)
	}
	if op := findTimer(act.Timers, TimerTWaitUECtxRelease); op == nil || !op.Cancel {
		t.Fatalf("TWaitUECtxRelease not cancelled: %+v", act.Timers)
	}
}

// TestHOAbort_KeepsUEOnSource — HANDOVER FAILURE / HANDOVER CANCEL
// clear the handover from PREPARING or EXECUTING; the UE never
// stopped pointing at the source, and the NH chain stays advanced.
func TestHOAbort_KeepsUEOnSource(t *testing.T) {
	d := timerTestDispatcher()
	for _, u := range []*UECtx{preparingUE(t, d), executingUE(t, d)} {
		act := d.handle(u, fsm.Event{Type: internalEventHOAbort})
		next, ok := act.Next.(*UECtx)
		if !ok {
			t.Fatalf("phase %s: Next is %T, want *UECtx", u.HandoverPhase, act.Next)
		}
		if next.HandoverPhase != HOPhaseNone {
			t.Fatalf("phase not cleared: %q", next.HandoverPhase)
		}
		if next.GNBGlobalIDHex != hoSourceGnb || next.RANUENGAPID != 7 {
			t.Fatalf("UE moved off the source on abort")
		}
		if next.NCC != 1 {
			t.Fatalf("NH chain rolled back on abort (NCC=%d)", next.NCC)
		}
		if op := findTimer(act.Timers, TimerTHandoverPrep); op == nil || !op.Cancel {
			t.Fatalf("THandoverPrep not cancelled: %+v", act.Timers)
		}
		if op := findTimer(act.Timers, TimerTRelocOverall); op == nil || !op.Cancel {
			t.Fatalf("TRelocOverall not cancelled: %+v", act.Timers)
		}
	}
}

// TestTHandoverPrepExpiry_AbortsWithFollowUp — the preparation guard
// fires with no ACKNOWLEDGE: the handover clears and the follow-up
// asks for a HANDOVER PREPARATION FAILURE toward the source
// (TS 38.413 §8.4.1.3) plus a target-side UE Context Release.
func TestTHandoverPrepExpiry_AbortsWithFollowUp(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(preparingUE(t, d), fsm.Event{Type: EventTHandoverPrepExpired})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.HandoverPhase != HOPhaseNone {
		t.Fatalf("phase=%q, want cleared", next.HandoverPhase)
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok {
		t.Fatalf("Reply is %T, want timerFollowUp", act.Reply)
	}
	if !fu.hoPrepFailure || fu.hoSourceGnb != hoSourceGnb || fu.hoSourceRanID != 7 {
		t.Fatalf("prep-failure follow-up wrong: %+v", fu)
	}
	if !fu.hoReleaseTarget || fu.hoTargetGnb != hoTargetGnb {
		t.Fatalf("target-release follow-up wrong: %+v", fu)
	}
}

// TestTRelocOverallExpiry_KeepsUEOnSource — the relocation guard fires
// with no NOTIFY: the UE stays on the source (the UECtx never
// switched) and the target's prepared resources are released.
func TestTRelocOverallExpiry_KeepsUEOnSource(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(executingUE(t, d), fsm.Event{Type: EventTRelocOverallExpired})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.HandoverPhase != HOPhaseNone {
		t.Fatalf("phase=%q, want cleared", next.HandoverPhase)
	}
	if next.GNBGlobalIDHex != hoSourceGnb || next.RANUENGAPID != 7 {
		t.Fatalf("UE moved off the source on TRelocOverall expiry")
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok {
		t.Fatalf("Reply is %T, want timerFollowUp", act.Reply)
	}
	if fu.hoPrepFailure {
		t.Fatalf("prep failure emitted after HANDOVER COMMAND — the source's own TNGRELOCoverall supervises it")
	}
	if !fu.hoReleaseTarget || fu.hoTargetGnb != hoTargetGnb || fu.hoTargetRanID != 9001 {
		t.Fatalf("target-release follow-up wrong: %+v", fu)
	}
}

// TestTWaitUECtxReleaseExpiry_LocalCleanup — the source never
// confirmed the release: local bookkeeping cleanup only, no sends.
func TestTWaitUECtxReleaseExpiry_LocalCleanup(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(executingUE(t, d), fsm.Event{
		Type: internalEventHONotifySwitch,
		Data: map[string]any{"targetRanUeNgapId": int64(9001)},
	})
	releasing := act.Next.(*UECtx)

	act = d.handle(releasing, fsm.Event{Type: EventTWaitUECtxReleaseExpired})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.HandoverPhase != HOPhaseNone {
		t.Fatalf("phase=%q, want cleared", next.HandoverPhase)
	}
	if next.GNBGlobalIDHex != hoTargetGnb {
		t.Fatalf("UE lost the target binding")
	}
	if act.Reply != nil || len(act.Timers) != 0 {
		t.Fatalf("local cleanup emitted sends/timers: %+v", act)
	}
}

// TestHandoverTimers_StaleFiresTolerated — every guard-timer fire
// arriving after the phase moved on must be a no-op (the scheduler's
// Cancel is best-effort; the phase field is the arbiter).
func TestHandoverTimers_StaleFiresTolerated(t *testing.T) {
	d := timerTestDispatcher()
	states := []*UECtx{hoRegisteredUE(), executingUE(t, d), {State: UEStateUnknown}}
	for _, ev := range []int{EventTHandoverPrepExpired, EventTWaitUECtxReleaseExpired} {
		for _, u := range states {
			act := d.handle(u, fsm.Event{Type: ev})
			if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
				t.Fatalf("event %d in phase %q mutated state: %+v", ev, u.HandoverPhase, act)
			}
		}
	}
	// TRelocOverall is only live in EXECUTING.
	for _, u := range []*UECtx{hoRegisteredUE(), preparingUE(t, d), {State: UEStateUnknown}} {
		act := d.handle(u, fsm.Event{Type: EventTRelocOverallExpired})
		if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
			t.Fatalf("TRelocOverall fire in phase %q mutated state: %+v", u.HandoverPhase, act)
		}
	}
}

// TestRecordN2Transfer persists the establishment-time §9.3.4.1 blob
// on the matching PDUSessionRef (and no-ops for unknown sessions).
func TestRecordN2Transfer(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.PDUSessions = []PDUSessionRef{{PDUSessionID: 5, SmContextRef: "ref-5", DNN: "internet"}}

	act := d.handle(u, fsm.Event{
		Type: internalEventRecordN2Transfer,
		Data: map[string]any{
			"pduSessionId": 5,
			"sst":          uint8(1),
			"sd":           []byte{0x01, 0x02, 0x03},
			"transfer":     []byte{0xa1, 0xa2},
		},
	})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	s := next.PDUSessions[0]
	if s.SST != 1 || !bytes.Equal(s.SD, []byte{0x01, 0x02, 0x03}) || !bytes.Equal(s.N2SetupTransfer, []byte{0xa1, 0xa2}) {
		t.Fatalf("session not updated: %+v", s)
	}

	act = d.handle(u, fsm.Event{
		Type: internalEventRecordN2Transfer,
		Data: map[string]any{"pduSessionId": 99, "transfer": []byte{0xff}},
	})
	if act.Next != nil {
		t.Fatalf("unknown session mutated state: %+v", act)
	}
}

// TestHandover_SurvivesPodRestart chains the full happy path with a
// UDSF-codec round-trip between every step — exactly what a peer
// replica does when it inherits an in-flight handover: reload the
// persisted UECtx and continue. The handover completes with the UE on
// the target and the bookkeeping cleared.
func TestHandover_SurvivesPodRestart(t *testing.T) {
	d := timerTestDispatcher()
	reload := func(u *UECtx) *UECtx {
		t.Helper()
		b, err := (Codec{}).Marshal(u)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		out, err := (Codec{}).Unmarshal(b)
		if err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return out.(*UECtx)
	}

	// Step 1 — HANDOVER REQUIRED → PREPARING persisted.
	act := d.handle(hoRegisteredUE(), hoPrepareEvent())
	u := reload(act.Next.(*UECtx)) // pod dies; peer reloads from UDSF
	if u.HandoverPhase != HOPhasePreparing || !bytes.Equal(u.HOSourceToTargetContainer, []byte{0xc0, 0xc1}) {
		t.Fatalf("PREPARING did not survive the restart: %+v", u)
	}

	// Step 2 — HANDOVER REQUEST ACKNOWLEDGE on the reloaded state.
	act = d.handle(u, fsm.Event{
		Type: internalEventHOExecute,
		Data: map[string]any{
			"targetRanUeNgapId": int64(9001),
			"admitted":          []HOAdmittedSession{{PDUSessionID: 5, N2SmInfo: []byte{0xd1, 0xd2}}},
		},
	})
	u = reload(act.Next.(*UECtx))
	if u.HandoverPhase != HOPhaseExecuting || u.HOTargetRANUENGAPID != 9001 {
		t.Fatalf("EXECUTING did not survive the restart: %+v", u)
	}
	if len(u.HOAdmitted) != 1 || !bytes.Equal(u.HOAdmitted[0].N2SmInfo, []byte{0xd1, 0xd2}) {
		t.Fatalf("admitted-session N2 blob did not survive: %+v", u.HOAdmitted)
	}

	// A stale THandoverPrep fire on the reloaded EXECUTING state is a
	// no-op — phase re-check after reload.
	if stale := d.handle(u, fsm.Event{Type: EventTHandoverPrepExpired}); stale.Next != nil {
		t.Fatalf("stale THandoverPrep fire after restart mutated state")
	}

	// Step 3 — HANDOVER NOTIFY on the reloaded state.
	act = d.handle(u, fsm.Event{
		Type: internalEventHONotifySwitch,
		Data: map[string]any{"targetRanUeNgapId": int64(9001)},
	})
	u = reload(act.Next.(*UECtx))
	if u.GNBGlobalIDHex != hoTargetGnb || u.RANUENGAPID != 9001 {
		t.Fatalf("target switch did not survive the restart: %+v", u)
	}

	// Step 4 — UE CONTEXT RELEASE COMPLETE closes it.
	act = d.handle(u, fsm.Event{Type: internalEventHOSourceReleased})
	u = reload(act.Next.(*UECtx))
	if u.HandoverPhase != HOPhaseNone || u.GNBGlobalIDHex != hoTargetGnb || u.State != UEStateRegistered {
		t.Fatalf("handover close did not survive the restart: %+v", u)
	}
}
