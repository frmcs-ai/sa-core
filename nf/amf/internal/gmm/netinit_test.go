// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// netinit_test.go — pure-handler unit tests for the three
// network-initiated 5GMM procedures: identification + T3570
// (TS 24.501 §5.4.3), generic UE configuration update + T3555
// (TS 24.501 §5.4.4), and network-initiated de-registration + T3522
// (TS 24.501 §5.5.2.3). Same split as timers_test.go: the fsm.Handler
// is a pure (State, Event) → Action function, so each transition is
// asserted directly without UDSF / etcd.
package gmm

import (
	"bytes"
	"context"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// mustNAS unwraps a generated-codec Encode() result in test setup,
// panicking on error so pinned-byte helpers and fixtures stay
// expression-shaped after the builders moved to codecs/gen/nas.
func mustNAS(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// --- identification procedure (TS 24.501 §5.4.3) + T3570 ---

// initiatedGUTIUE returns a UECtx in REGISTRATION-INITIATED carrying
// an unresolvable 5G-GUTI — the state handleInitialRegistration left
// after a GUTI attach.
func initiatedGUTIUE() *UECtx {
	return &UECtx{
		State:              UEStateRegistrationInitiated,
		AMFUENGAPID:        42,
		RANUENGAPID:        7,
		GNBGlobalIDHex:     "aabbcc",
		MobileIdentityKind: "GUTI",
		MobileIdentityHex:  "f202f839cafe0000deadbeef",
	}
}

// TestIdentityRequestBytes pins the IDENTITY REQUEST wire image:
// plain 5GMM header + message type 0x5B (TS 24.501 Table 9.7.1) +
// Identity type "SUCI" (§9.11.3.3 Table 9.11.3.3.1: bits 3..1 = 001).
func TestIdentityRequestBytes(t *testing.T) {
	got, err := buildIdentityRequestSUCI()
	if err != nil {
		t.Fatalf("buildIdentityRequestSUCI: %v", err)
	}
	want := []byte{0x7E, 0x00, 0x5B, 0x01}
	if !bytes.Equal(got, want) {
		t.Fatalf("IDENTITY REQUEST = % x, want % x", got, want)
	}
}

// TestStartIdentification_ArmsT3570 — send+arm: entering the
// identification procedure moves the UE to IDENTIFICATION-PENDING and
// arms T3570 with the infra/timers constant (TS 24.501 §5.4.3.2).
func TestStartIdentification_ArmsT3570(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(initiatedGUTIUE(), fsm.Event{
		Type: internalEventStartIdentification,
		Data: map[string]any{"ranUeNgapId": int64(7)},
	})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.State != UEStateIdentificationPending {
		t.Fatalf("state=%s, want IDENTIFICATION-PENDING", next.State)
	}
	if next.IdentityRetransmits != 0 {
		t.Fatalf("IdentityRetransmits=%d, want 0", next.IdentityRetransmits)
	}
	op := findTimer(act.Timers, TimerT3570)
	if op == nil || op.Cancel {
		t.Fatalf("T3570 not armed: %+v", act.Timers)
	}
	if op.After != timers.T3570 {
		t.Fatalf("T3570 After=%v, want %v (infra/timers constant)", op.After, timers.T3570)
	}
	if op.OnFire.Type != EventT3570Expired {
		t.Fatalf("OnFire=%d, want EventT3570Expired", op.OnFire.Type)
	}
}

// TestStartIdentification_IgnoredOutsideRegistration — only a UE
// mid-initial-registration enters identification.
func TestStartIdentification_IgnoredOutsideRegistration(t *testing.T) {
	d := timerTestDispatcher()
	for _, st := range []UEState{UEStateUnknown, UEStateRegistered, UEStateAuthPending} {
		act := d.handle(&UECtx{State: st}, fsm.Event{Type: internalEventStartIdentification})
		if act.Next != nil || len(act.Timers) != 0 {
			t.Fatalf("state %s: got Action %+v, want zero Action", st, act)
		}
	}
}

// TestIdentityResolved_CancelsT3570 — response+cancel: the IDENTITY
// RESPONSE stops T3570 (TS 24.501 §5.4.3.4) and returns the UE to
// REGISTRATION-INITIATED with the SUCI in place of the GUTI.
func TestIdentityResolved_CancelsT3570(t *testing.T) {
	d := timerTestDispatcher()
	u := initiatedGUTIUE()
	u.State = UEStateIdentificationPending
	u.IdentityRetransmits = 2

	const suciHex = "0102f83900000f0011223344"
	act := d.handle(u, fsm.Event{
		Type: internalEventIdentityResolved,
		Data: map[string]any{
			"ranUeNgapId":           int64(7),
			FieldMobileIdentityKind: "SUCI",
			FieldMobileIdentityHex:  suciHex,
		},
	})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.State != UEStateRegistrationInitiated {
		t.Fatalf("state=%s, want REGISTRATION-INITIATED", next.State)
	}
	if next.MobileIdentityKind != "SUCI" || next.MobileIdentityHex != suciHex {
		t.Fatalf("identity=%s:%s, want SUCI:%s",
			next.MobileIdentityKind, next.MobileIdentityHex, suciHex)
	}
	if next.IdentityRetransmits != 0 {
		t.Fatalf("IdentityRetransmits=%d, want 0", next.IdentityRetransmits)
	}
	op := findTimer(act.Timers, TimerT3570)
	if op == nil || !op.Cancel {
		t.Fatalf("T3570 not cancelled: %+v", act.Timers)
	}
}

// TestT3570Expiry_RetransmitsAndRearms — an expiry below the bound
// increments the persisted counter, re-arms T3570 and asks the
// follow-up to retransmit the IDENTITY REQUEST (TS 24.501 §5.4.3.6
// case b: "on the first expiry of the timer T3570, retransmit the
// IDENTITY REQUEST message and reset and restart the timer T3570").
func TestT3570Expiry_RetransmitsAndRearms(t *testing.T) {
	d := timerTestDispatcher()
	u := initiatedGUTIUE()
	u.State = UEStateIdentificationPending
	u.IdentityRetransmits = 1

	act := d.handle(u, fsm.Event{Type: EventT3570Expired})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.IdentityRetransmits != 2 {
		t.Fatalf("IdentityRetransmits=%d, want 2", next.IdentityRetransmits)
	}
	op := findTimer(act.Timers, TimerT3570)
	if op == nil || op.Cancel || op.After != timers.T3570 {
		t.Fatalf("T3570 not re-armed: %+v", act.Timers)
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok {
		t.Fatalf("Reply is %T, want timerFollowUp", act.Reply)
	}
	wantNAS, err := buildIdentityRequestSUCI()
	if err != nil {
		t.Fatalf("buildIdentityRequestSUCI: %v", err)
	}
	if !bytes.Equal(fu.sendNAS, wantNAS) {
		t.Fatalf("follow-up sendNAS=% x, want the IDENTITY REQUEST", fu.sendNAS)
	}
	if fu.ranUeNgapID != u.RANUENGAPID {
		t.Fatalf("follow-up ranUeNgapID=%d, want %d", fu.ranUeNgapID, u.RANUENGAPID)
	}
}

// TestT3570Expiry_AbortsAfterMaxRetransmits — "on the fifth expiry of
// timer T3570, the network shall abort the identification procedure
// and any ongoing 5GMM procedure" (TS 24.501 §5.4.3.6 case b): the
// registration lands in REGISTRATION-REJECTED, nothing is re-armed.
func TestT3570Expiry_AbortsAfterMaxRetransmits(t *testing.T) {
	d := timerTestDispatcher()
	u := initiatedGUTIUE()
	u.State = UEStateIdentificationPending
	u.IdentityRetransmits = uint8(timers.NASMaxRetransmit)

	act := d.handle(u, fsm.Event{Type: EventT3570Expired})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.State != UEStateRegistrationRejected {
		t.Fatalf("state=%s, want REGISTRATION-REJECTED", next.State)
	}
	if len(act.Timers) != 0 {
		t.Fatalf("timers emitted on abort: %+v", act.Timers)
	}
	if act.Reply != nil {
		t.Fatalf("follow-up emitted on abort: %+v", act.Reply)
	}
}

// TestT3570Expiry_StaleFireTolerated — the UE answered (state moved
// on) or the record is gone: a racing fire must be a no-op.
func TestT3570Expiry_StaleFireTolerated(t *testing.T) {
	d := timerTestDispatcher()
	for _, u := range []*UECtx{registeredUE(), {State: UEStateUnknown}, {State: UEStateAuthPending}} {
		act := d.handle(u, fsm.Event{Type: EventT3570Expired})
		if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
			t.Fatalf("stale fire (state %s) mutated state: %+v", u.State, act)
		}
	}
}

// TestUnknownGUTI_Identity_ResumeRegistration_FlowAtHandlerLevel
// chains the pure handlers end-to-end: a GUTI attach enters
// identification (T3570 armed), the IDENTITY RESPONSE resolves the
// SUCI (T3570 stopped, registration resumes), and the normal 5G-AKA
// flow proceeds (AUTH-PENDING, T3560 armed) — TS 24.501 §5.4.3.2 →
// §5.4.3.4 → §5.4.1.3.
func TestUnknownGUTI_Identity_ResumeRegistration_FlowAtHandlerLevel(t *testing.T) {
	d := timerTestDispatcher()

	// Step 1 — InitialUEMessage with a GUTI mobile identity.
	act := d.handle(&UECtx{AMFUENGAPID: 42}, fsm.Event{
		Type: EventInitialRegistration,
		Data: map[string]any{
			FieldRegistrationTypeRaw: uint8(1),
			FieldRANUENGAPID:         int64(7),
			FieldGNBGlobalIDHex:      "aabbcc",
			FieldMobileIdentityKind:  "GUTI",
			FieldMobileIdentityHex:   "f202f839cafe0000deadbeef",
		},
	})
	u := act.Next.(*UECtx)
	if u.State != UEStateRegistrationInitiated || u.MobileIdentityKind != "GUTI" {
		t.Fatalf("after initial reg: state=%s mi=%s", u.State, u.MobileIdentityKind)
	}

	// Step 2 — the AMF cannot resolve the GUTI: identification opens.
	act = d.handle(u, fsm.Event{
		Type: internalEventStartIdentification,
		Data: map[string]any{"ranUeNgapId": int64(7)},
	})
	u = act.Next.(*UECtx)
	if u.State != UEStateIdentificationPending {
		t.Fatalf("after start identification: state=%s", u.State)
	}
	if op := findTimer(act.Timers, TimerT3570); op == nil || op.Cancel {
		t.Fatalf("T3570 not armed: %+v", act.Timers)
	}

	// Step 3 — IDENTITY RESPONSE delivers the SUCI.
	const suciHex = "0102f83900000f0011223344"
	act = d.handle(u, fsm.Event{
		Type: internalEventIdentityResolved,
		Data: map[string]any{
			"ranUeNgapId":           int64(7),
			FieldMobileIdentityKind: "SUCI",
			FieldMobileIdentityHex:  suciHex,
		},
	})
	u = act.Next.(*UECtx)
	if u.State != UEStateRegistrationInitiated || u.MobileIdentityKind != "SUCI" {
		t.Fatalf("after identity resolved: state=%s mi=%s", u.State, u.MobileIdentityKind)
	}
	if op := findTimer(act.Timers, TimerT3570); op == nil || !op.Cancel {
		t.Fatalf("T3570 not cancelled: %+v", act.Timers)
	}

	// Step 4 — the registration resumes on the normal 5G-AKA path:
	// the auth vector lands, AUTH-PENDING is entered, T3560 armed.
	act = d.handle(u, fsm.Event{
		Type: internalEventStoreAuthVector,
		Data: map[string]any{
			"authCtxId":   "ctx-1",
			"rand":        make([]byte, 16),
			"autn":        make([]byte, 16),
			"hxresStar":   make([]byte, 16),
			"ranUeNgapId": int64(7),
		},
	})
	u = act.Next.(*UECtx)
	if u.State != UEStateAuthPending {
		t.Fatalf("after auth vector: state=%s, want AUTH-PENDING", u.State)
	}
	if u.MobileIdentityKind != "SUCI" || u.MobileIdentityHex != suciHex {
		t.Fatalf("resumed flow lost the resolved SUCI: %s:%s",
			u.MobileIdentityKind, u.MobileIdentityHex)
	}
	if op := findTimer(act.Timers, TimerT3560); op == nil || op.Cancel {
		t.Fatalf("T3560 not armed on resumed flow: %+v", act.Timers)
	}
}

// --- generic UE configuration update (TS 24.501 §5.4.4) + T3555 ---

// cucPendingUE returns a REGISTERED UE with a GUTI-reallocating CUC
// in flight.
func cucPendingUE() *UECtx {
	u := registeredUE()
	u.CUCPending = true
	u.PendingGUTITMSI = []byte{0x11, 0x22, 0x33, 0x44}
	u.CUCRetxPlain = mustNAS(buildConfigurationUpdateCommandGUTI(
		u.PendingGUTITMSI, []byte{0x02, 0xF8, 0x39}, 1, 1, 0))
	u.DLCount = 3
	return u
}

// TestCUCBytes pins the CONFIGURATION UPDATE COMMAND wire image:
// message type 0x54 (TS 24.501 Table 9.7.1), Configuration update
// indication 0xD1 = IEI 0xD + ACK bit ("acknowledgement requested",
// §9.11.3.18 octet 1 bit 1 — mandated when a new 5G-GUTI is included,
// §5.4.4.2), then the 5G-GUTI as TLV-E 0x77.
func TestCUCBytes(t *testing.T) {
	tmsi := []byte{0xde, 0xad, 0xbe, 0xef}
	plmn := []byte{0x02, 0xF8, 0x39}
	got := mustNAS(buildConfigurationUpdateCommandGUTI(tmsi, plmn, 1, 1, 0))
	if got[0] != 0x7E || got[1] != 0x00 || got[2] != 0x54 {
		t.Fatalf("header = % x, want 7e 00 54", got[:3])
	}
	if got[3] != 0xD1 {
		t.Fatalf("CUI = %#x, want 0xD1 (ack requested)", got[3])
	}
	if got[4] != 0x77 {
		t.Fatalf("IEI = %#x, want 0x77 (5G-GUTI)", got[4])
	}
	wantGUTI := buildGUTIMobileIdentity(tmsi, plmn, 1, 1, 0)
	if int(got[5])<<8|int(got[6]) != len(wantGUTI) {
		t.Fatalf("GUTI LVE length = %d, want %d", int(got[5])<<8|int(got[6]), len(wantGUTI))
	}
	if !bytes.Equal(got[7:], wantGUTI) {
		t.Fatalf("GUTI content = % x, want % x", got[7:], wantGUTI)
	}
}

// TestCUCSent_ArmsT3555 — send+arm: the CUC-sent transition marks the
// update pending, keeps the OLD GUTI authoritative (the new 5G-TMSI
// only lands in PendingGUTITMSI — TS 24.501 §5.4.4.4 flips validity
// only on COMPLETE) and arms T3555.
func TestCUCSent_ArmsT3555(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	oldTMSI := append([]byte(nil), u.GUTITMSI...)
	newTMSI := []byte{0x11, 0x22, 0x33, 0x44}
	plain := mustNAS(buildConfigurationUpdateCommandGUTI(newTMSI, []byte{0x02, 0xF8, 0x39}, 1, 1, 0))

	act := d.handle(u, fsm.Event{
		Type: internalEventCUCSent,
		Data: map[string]any{
			"pendingGutiTmsi": newTMSI,
			"cucRetxPlain":    plain,
			"dlCount":         uint32(4),
		},
	})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if !next.CUCPending || next.CUCRetransmits != 0 {
		t.Fatalf("pending=%v retrans=%d, want true/0", next.CUCPending, next.CUCRetransmits)
	}
	if !bytes.Equal(next.GUTITMSI, oldTMSI) {
		t.Fatalf("old GUTI overwritten before COMPLETE: % x", next.GUTITMSI)
	}
	if !bytes.Equal(next.PendingGUTITMSI, newTMSI) {
		t.Fatalf("PendingGUTITMSI=% x, want % x", next.PendingGUTITMSI, newTMSI)
	}
	if next.DLCount != 4 {
		t.Fatalf("DLCount=%d, want 4", next.DLCount)
	}
	op := findTimer(act.Timers, TimerT3555)
	if op == nil || op.Cancel {
		t.Fatalf("T3555 not armed: %+v", act.Timers)
	}
	if op.After != timers.T3555 {
		t.Fatalf("T3555 After=%v, want %v (infra/timers constant)", op.After, timers.T3555)
	}
	if op.OnFire.Type != EventT3555Expired {
		t.Fatalf("OnFire=%d, want EventT3555Expired", op.OnFire.Type)
	}
}

// TestCUCComplete_CancelsT3555AndPromotesGUTI — response+cancel:
// "Upon receipt of the CONFIGURATION UPDATE COMPLETE message, the AMF
// shall stop the timer T3555" and "shall consider the new 5G-GUTI as
// valid and the old 5G-GUTI as invalid" (TS 24.501 §5.4.4.4).
func TestCUCComplete_CancelsT3555AndPromotesGUTI(t *testing.T) {
	d := timerTestDispatcher()
	u := cucPendingUE()
	newTMSI := append([]byte(nil), u.PendingGUTITMSI...)

	act := d.handle(u, fsm.Event{
		Type: internalEventCUCComplete,
		Data: map[string]any{"ulCount": uint32(9)},
	})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if !bytes.Equal(next.GUTITMSI, newTMSI) {
		t.Fatalf("GUTITMSI=% x, want the promoted new TMSI % x", next.GUTITMSI, newTMSI)
	}
	if next.CUCPending || next.PendingGUTITMSI != nil || next.CUCRetxPlain != nil {
		t.Fatalf("pending state not cleared: %+v", next)
	}
	if next.ULCount != 9 {
		t.Fatalf("ULCount=%d, want 9", next.ULCount)
	}
	op := findTimer(act.Timers, TimerT3555)
	if op == nil || !op.Cancel {
		t.Fatalf("T3555 not cancelled: %+v", act.Timers)
	}
}

// TestT3555Expiry_RetransmitsAndRearms — the retransmission is
// re-wrapped under the then-current DL NAS COUNT (never reused,
// TS 33.501 §6.4.3.1), the counter increments and T3555 restarts
// (TS 24.501 §5.4.4.6 case a).
func TestT3555Expiry_RetransmitsAndRearms(t *testing.T) {
	d := timerTestDispatcher()
	u := cucPendingUE()
	u.CUCRetransmits = 2

	act := d.handle(u, fsm.Event{Type: EventT3555Expired})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.CUCRetransmits != 3 {
		t.Fatalf("CUCRetransmits=%d, want 3", next.CUCRetransmits)
	}
	if next.DLCount != u.DLCount+1 {
		t.Fatalf("DLCount=%d, want %d (advanced past the retransmit)", next.DLCount, u.DLCount+1)
	}
	op := findTimer(act.Timers, TimerT3555)
	if op == nil || op.Cancel || op.After != timers.T3555 {
		t.Fatalf("T3555 not re-armed: %+v", act.Timers)
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok {
		t.Fatalf("Reply is %T, want timerFollowUp", act.Reply)
	}
	if len(fu.sendNAS) == 0 || fu.sendNAS[1] != SHTIntegrityCiphered {
		t.Fatalf("follow-up sendNAS not a secured downlink: % x", fu.sendNAS[:min3(len(fu.sendNAS), 8)])
	}
}

// TestT3555Expiry_AbortsAfterMaxRetransmits — "on the fifth expiry of
// timer T3555, the procedure shall be aborted. In addition, if the
// CONFIGURATION UPDATE COMMAND message includes the 5G-GUTI IE, the
// network shall behave as described in case b)-1)" (TS 24.501
// §5.4.4.6) — i.e. old AND new GUTI stay valid: PendingGUTITMSI is
// retained after the abort.
func TestT3555Expiry_AbortsAfterMaxRetransmits(t *testing.T) {
	d := timerTestDispatcher()
	u := cucPendingUE()
	u.CUCRetransmits = uint8(timers.NASMaxRetransmit)
	newTMSI := append([]byte(nil), u.PendingGUTITMSI...)
	oldTMSI := append([]byte(nil), u.GUTITMSI...)

	act := d.handle(u, fsm.Event{Type: EventT3555Expired})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.CUCPending {
		t.Fatalf("CUCPending=true after abort, want false")
	}
	if !bytes.Equal(next.GUTITMSI, oldTMSI) || !bytes.Equal(next.PendingGUTITMSI, newTMSI) {
		t.Fatalf("both GUTIs must stay valid after abort (§5.4.4.6 b.1): old=% x pending=% x",
			next.GUTITMSI, next.PendingGUTITMSI)
	}
	if len(act.Timers) != 0 || act.Reply != nil {
		t.Fatalf("abort emitted timers/follow-up: %+v", act)
	}
}

// TestT3555Expiry_StaleFireTolerated — the UE acknowledged (pending
// cleared) or the record is gone: a racing fire must be a no-op.
func TestT3555Expiry_StaleFireTolerated(t *testing.T) {
	d := timerTestDispatcher()
	for _, u := range []*UECtx{registeredUE(), {State: UEStateUnknown}} {
		act := d.handle(u, fsm.Event{Type: EventT3555Expired})
		if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
			t.Fatalf("stale fire (state %s) mutated state: %+v", u.State, act)
		}
	}
}

// --- network-initiated de-registration (TS 24.501 §5.5.2.3) + T3522 ---

// mtDeregPendingUE returns a REGISTERED UE with an MT DEREGISTRATION
// REQUEST in flight.
func mtDeregPendingUE() *UECtx {
	u := registeredUE()
	u.MTDeregPending = true
	u.MTDeregRetxPlain = mustNAS(buildMTDeregistrationRequest(true, 0))
	u.DLCount = 3
	u.PDUSessions = []PDUSessionRef{{PDUSessionID: 5, SmContextRef: "ref-5", DNN: "internet"}}
	return u
}

// TestMTDeregRequestBytes pins the DEREGISTRATION REQUEST (UE
// terminated) wire image: message type 0x47 (TS 24.501 Table 9.7.1);
// De-registration type per §9.11.3.20 network→UE direction — bit 4
// (switch off) spare/zero, bit 3 re-registration required, bits 2..1
// access type 01 (3GPP); optional 5GMM cause as TV 0x58.
func TestMTDeregRequestBytes(t *testing.T) {
	got := mustNAS(buildMTDeregistrationRequest(false, 0))
	if !bytes.Equal(got, []byte{0x7E, 0x00, 0x47, 0x01}) {
		t.Fatalf("no-rereg no-cause = % x, want 7e 00 47 01", got)
	}
	got = mustNAS(buildMTDeregistrationRequest(true, 0))
	if !bytes.Equal(got, []byte{0x7E, 0x00, 0x47, 0x05}) {
		t.Fatalf("rereg = % x, want 7e 00 47 05 (bit 3 set)", got)
	}
	got = mustNAS(buildMTDeregistrationRequest(true, 62))
	if !bytes.Equal(got, []byte{0x7E, 0x00, 0x47, 0x05, 0x58, 62}) {
		t.Fatalf("rereg+cause#62 = % x, want 7e 00 47 05 58 3e", got)
	}
}

// TestMTDeregSent_ArmsT3522 — send+arm: "The network shall start
// timer T3522" (TS 24.501 §5.5.2.3.1).
func TestMTDeregSent_ArmsT3522(t *testing.T) {
	d := timerTestDispatcher()
	plain := mustNAS(buildMTDeregistrationRequest(true, 0))

	act := d.handle(registeredUE(), fsm.Event{
		Type: internalEventMTDeregSent,
		Data: map[string]any{
			"mtDeregRetxPlain": plain,
			"dlCount":          uint32(4),
		},
	})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if !next.MTDeregPending || next.MTDeregRetransmits != 0 {
		t.Fatalf("pending=%v retrans=%d, want true/0", next.MTDeregPending, next.MTDeregRetransmits)
	}
	if !bytes.Equal(next.MTDeregRetxPlain, plain) {
		t.Fatalf("retransmit buffer not persisted")
	}
	op := findTimer(act.Timers, TimerT3522)
	if op == nil || op.Cancel {
		t.Fatalf("T3522 not armed: %+v", act.Timers)
	}
	if op.After != timers.T3522 {
		t.Fatalf("T3522 After=%v, want %v (infra/timers constant)", op.After, timers.T3522)
	}
	if op.OnFire.Type != EventT3522Expired {
		t.Fatalf("OnFire=%d, want EventT3522Expired", op.OnFire.Type)
	}
}

// TestMTDeregComplete_TombstonesAndCancelsT3522 — response+cancel:
// "The network shall stop timer T3522 upon receipt of the
// DEREGISTRATION ACCEPT message. The network shall enter state
// 5GMM-DEREGISTERED" (TS 24.501 §5.5.2.3.3) — the tombstoned record
// IS the DEREGISTERED state in this architecture.
func TestMTDeregComplete_TombstonesAndCancelsT3522(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(mtDeregPendingUE(), fsm.Event{Type: internalEventMTDeregComplete})

	if act.Next != fsm.Tombstone {
		t.Fatalf("Next=%v, want fsm.Tombstone", act.Next)
	}
	op := findTimer(act.Timers, TimerT3522)
	if op == nil || !op.Cancel {
		t.Fatalf("T3522 not cancelled: %+v", act.Timers)
	}
}

// TestMTDeregComplete_IgnoredWithoutPending — a DEREGISTRATION ACCEPT
// with no MT de-registration in flight must not tombstone anything.
func TestMTDeregComplete_IgnoredWithoutPending(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{Type: internalEventMTDeregComplete})
	if act.Next != nil || len(act.Timers) != 0 {
		t.Fatalf("got Action %+v, want zero Action", act)
	}
}

// TestT3522Expiry_RetransmitsAndRearms — TS 24.501 §5.5.2.3.5 case a:
// "On the first expiry of the timer, the network shall retransmit the
// DEREGISTRATION REQUEST message and shall start timer T3522."
func TestT3522Expiry_RetransmitsAndRearms(t *testing.T) {
	d := timerTestDispatcher()
	u := mtDeregPendingUE()
	u.MTDeregRetransmits = 1

	act := d.handle(u, fsm.Event{Type: EventT3522Expired})

	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.MTDeregRetransmits != 2 {
		t.Fatalf("MTDeregRetransmits=%d, want 2", next.MTDeregRetransmits)
	}
	if next.DLCount != u.DLCount+1 {
		t.Fatalf("DLCount=%d, want %d", next.DLCount, u.DLCount+1)
	}
	op := findTimer(act.Timers, TimerT3522)
	if op == nil || op.Cancel || op.After != timers.T3522 {
		t.Fatalf("T3522 not re-armed: %+v", act.Timers)
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok {
		t.Fatalf("Reply is %T, want timerFollowUp", act.Reply)
	}
	if len(fu.sendNAS) == 0 || fu.sendNAS[1] != SHTIntegrityCiphered {
		t.Fatalf("follow-up sendNAS not a secured downlink: % x", fu.sendNAS[:min3(len(fu.sendNAS), 8)])
	}
}

// TestT3522Expiry_FinalExpiryDeregistersAnyway — "on the fifth expiry
// of timer T3522, the de-registration procedure shall be aborted. The
// network shall change to the state 5GMM-DEREGISTERED" (TS 24.501
// §5.5.2.3.5 case a): tombstone + the same SBI cleanup payload as the
// implicit de-registration path.
func TestT3522Expiry_FinalExpiryDeregistersAnyway(t *testing.T) {
	d := timerTestDispatcher()
	u := mtDeregPendingUE()
	u.MTDeregRetransmits = uint8(timers.NASMaxRetransmit)

	act := d.handle(u, fsm.Event{Type: EventT3522Expired})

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

// TestT3522Expiry_StaleFireTolerated — the UE accepted (record
// tombstoned → Initial state on a racing fire) or the pending flag is
// already cleared: no-op.
func TestT3522Expiry_StaleFireTolerated(t *testing.T) {
	d := timerTestDispatcher()
	for _, u := range []*UECtx{registeredUE(), {State: UEStateUnknown}} {
		act := d.handle(u, fsm.Event{Type: EventT3522Expired})
		if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
			t.Fatalf("stale fire (state %s) mutated state: %+v", u.State, act)
		}
	}
}

// --- UDM-driven local de-registration (TS 29.503 §5.3.2.3.2 consumer;
// composition documented on DispatchLocalDeregistration) ---

// nopScheduler satisfies fsm.Scheduler so handler tests can assert the
// timer cancels the local-dereg handler emits when a scheduler is
// wired.
type nopScheduler struct{}

func (nopScheduler) Arm(context.Context, string, fsm.TimerOp) error { return nil }

// TestLocalDereg_TombstonesWithCleanupFollowUp — the UDM-driven local
// de-registration tombstones the REGISTERED record, cancels every
// supervision timer a REGISTERED UE can hold, and requests the same
// SBI cleanup as the TS 24.501 §5.3.7 implicit de-registration expiry
// via the follow-up reply.
func TestLocalDereg_TombstonesWithCleanupFollowUp(t *testing.T) {
	d := &Dispatcher{cfg: Config{Scheduler: nopScheduler{}}}
	u := registeredUE()
	u.CMIdle = true // typical CM-IDLE fallback shape
	u.PDUSessions = []PDUSessionRef{{PDUSessionID: 5, SmContextRef: "ref-9"}}

	act := d.handle(u, fsm.Event{Type: internalEventLocalDereg})
	if act.Next != fsm.Tombstone {
		t.Fatalf("Next=%v, want fsm.Tombstone", act.Next)
	}
	for _, id := range []string{TimerT3513, TimerMobileReachable, TimerImplicitDereg, TimerT3522, TimerT3555} {
		op := findTimer(act.Timers, id)
		if op == nil || !op.Cancel {
			t.Errorf("%s not cancelled: %+v", id, act.Timers)
		}
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok || !fu.implicitDereg {
		t.Fatalf("Reply=%+v, want implicit-dereg follow-up", act.Reply)
	}
	if fu.supi != u.SUPI {
		t.Errorf("follow-up supi=%q, want %q", fu.supi, u.SUPI)
	}
	if len(fu.pduSessions) != 1 || fu.pduSessions[0].SmContextRef != "ref-9" {
		t.Errorf("follow-up pduSessions=%+v, want the UE's sessions", fu.pduSessions)
	}
	if len(fu.snssais) == 0 {
		t.Errorf("follow-up snssais empty, want candidate S-NSSAIs for the NSAC DECREASE")
	}
}

// TestLocalDereg_NoSchedulerEmitsNoTimerOps — without a scheduler
// nothing was ever armed; emitting cancels would fail the Dispatch
// with fsm.ErrSchedulerRequired.
func TestLocalDereg_NoSchedulerEmitsNoTimerOps(t *testing.T) {
	d := timerTestDispatcher() // nil Scheduler
	act := d.handle(registeredUE(), fsm.Event{Type: internalEventLocalDereg})
	if act.Next != fsm.Tombstone {
		t.Fatalf("Next=%v, want fsm.Tombstone", act.Next)
	}
	if len(act.Timers) != 0 {
		t.Fatalf("Timers=%+v, want none without a scheduler", act.Timers)
	}
}

// TestLocalDereg_IgnoredOutsideRegistered — only a REGISTERED UE has a
// context worth tearing down; a stale notification for an unknown or
// mid-registration UE is a no-op (the callback consumer answers 204
// regardless — the "deregistered" outcome already holds).
func TestLocalDereg_IgnoredOutsideRegistered(t *testing.T) {
	d := timerTestDispatcher()
	for _, u := range []*UECtx{{State: UEStateUnknown}, {State: UEStateAuthPending}} {
		act := d.handle(u, fsm.Event{Type: internalEventLocalDereg})
		if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
			t.Fatalf("state %s mutated: %+v", u.State, act)
		}
	}
}
