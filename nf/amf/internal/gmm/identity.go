// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// identity.go — the 5GMM identification procedure (TS 24.501 §5.4.3),
// network side. Triggered when a Registration Request carries a
// 5G-GUTI this AMF set cannot resolve to a SUPI: the AMF sends an
// IDENTITY REQUEST with Identity type "SUCI" and arms T3570
// (§5.4.3.2); the IDENTITY RESPONSE delivers a SUCI and the
// registration resumes on the normal 5G-AKA path (§5.4.3.4). T3570
// expiry retransmits the IDENTITY REQUEST up to NASMaxRetransmit
// times; "on the fifth expiry of timer T3570, the network shall abort
// the identification procedure and any ongoing 5GMM procedure"
// (§5.4.3.6 case b).
//
// The identification runs pre-authentication, so both the IDENTITY
// REQUEST and the IDENTITY RESPONSE are plain NAS (no security
// context exists yet) — same posture as the Authentication Request /
// Response pair.
package gmm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// TimerT3570 — IDENTITY REQUEST retransmit timer ID (TS 24.501 §10.2
// Table 10.2.2, started on transmission of the IDENTITY REQUEST).
const TimerT3570 = "T3570"

// identityTypeSUCI — 5GS identity type "SUCI" (TS 24.501 §9.11.3.3
// Table 9.11.3.3.1: bits 3..1 = 001).
const identityTypeSUCI byte = 0x01

// buildIdentityRequestSUCI renders an IDENTITY REQUEST (TS 24.501
// §8.2.23, Table 8.2.21.1.1) requesting a SUCI. The wire bytes are
// produced by the generated NAS codec (codecs/gen/nas,
// gennas.IdentityRequest) — the plain 5GMM header (EPD 0x7E ‖ SHT=0 ‖
// MT 0x5B) plus the octet-4 half octet carrying the Identity type
// (low nibble, §9.11.3.3) with the spare half octet zero. The SUCI
// identity type value (1) is kept via identityTypeSUCI.
//
// Deterministic, so the T3570 retransmission re-emits identical bytes.
func buildIdentityRequestSUCI() ([]byte, error) {
	msg := &gennas.IdentityRequest{
		IdentityType: gennas.ServiceType{Value: identityTypeSUCI},
		Spare:        gennas.NASKeySetIdentifier{},
	}
	return msg.Encode()
}

// startIdentification opens the identification procedure for a UE
// whose Registration Request carried an unresolvable 5G-GUTI: persist
// IDENTIFICATION-PENDING (arming T3570 in the same transition) and
// hand the IDENTITY REQUEST back for DownlinkNASTransport
// (TS 24.501 §5.4.3.2).
func (d *Dispatcher) startIdentification(ctx context.Context, amfUeNgapID, ranUeNgapID int64) (*Outcome, error) {
	ev := fsm.Event{
		Type: internalEventStartIdentification,
		Data: map[string]any{"ranUeNgapId": ranUeNgapID},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist IDENTIFICATION-PENDING: %w", err)
	}
	nas, err := buildIdentityRequestSUCI()
	if err != nil {
		return nil, fmt.Errorf("gmm: encode IDENTITY REQUEST: %w", err)
	}
	return &Outcome{
		Kind:        OutcomeIdentityRequest,
		AMFUENGAPID: amfUeNgapID,
		RANUENGAPID: ranUeNgapID,
		NASPDU:      nas,
	}, nil
}

// DispatchIdentityResponse is invoked by the NGAP UplinkNASTransport
// handler when a plain IDENTITY RESPONSE (TS 24.501 Table 8.2.22.1.1)
// arrives. miKind/miHex describe the 5GS mobile identity the UE
// delivered (same shape the InitialUEMessage handler produces).
//
// TS 24.501 §5.4.3.4: "Upon receipt of the IDENTITY RESPONSE the
// network shall stop the timer T3570." The cancel rides the same
// transition that leaves IDENTIFICATION-PENDING. A SUCI resumes the
// suspended registration on the normal 5G-AKA path; anything else
// (the UE answered "No identity" per §5.4.3.5 case b, or an identity
// type the AMF cannot use) rejects the registration with cause #9
// "UE identity cannot be derived by the network" (§5.5.1.2.5).
func (d *Dispatcher) DispatchIdentityResponse(ctx context.Context, amfUeNgapID, ranUeNgapID int64, miKind, miHex string) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	rec, err := d.cfg.State.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return nil, fmt.Errorf("gmm: decode UE ctx: %w", err)
	}
	if u.State != UEStateIdentificationPending {
		return nil, fmt.Errorf("gmm: UE state=%s, want IDENTIFICATION-PENDING", u.State)
	}

	if miKind != "SUCI" {
		// The IDENTITY RESPONSE did not deliver a SUCI. Cancel T3570
		// via the reject transition and abort the registration with
		// cause #9 (TS 24.501 §5.5.1.2.5).
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCauseUEIdentityCannotBeDerived,
			fmt.Errorf("gmm: IDENTITY RESPONSE carried %q, want SUCI", miKind))
	}

	// Persist the resolved identity + cancel T3570, returning the UE
	// to REGISTRATION-INITIATED so the normal flow takes over.
	ev := fsm.Event{
		Type: internalEventIdentityResolved,
		Data: map[string]any{
			"ranUeNgapId":           ranUeNgapID,
			FieldMobileIdentityKind: "SUCI",
			FieldMobileIdentityHex:  miHex,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist identity resolved: %w", err)
	}

	// Resume the registration: same steps 2+3 the plain-SUCI attach
	// runs (TS 24.501 §5.4.3.4 — the triggering procedure continues).
	return d.startAuthentication(ctx, amfUeNgapID, ranUeNgapID, "SUCI", miHex)
}

// handleStartIdentification persists IDENTIFICATION-PENDING and arms
// T3570 (TS 24.501 §5.4.3.2). Only a UE mid-initial-registration can
// enter identification; anything else is a stale trigger.
func (d *Dispatcher) handleStartIdentification(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistrationInitiated {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.State = UEStateIdentificationPending
	next.RANUENGAPID = getI64(ev.Data, "ranUeNgapId")
	next.IdentityRetransmits = 0
	next.LastEventAt = now
	ops := []fsm.TimerOp{{
		ID:     TimerT3570,
		After:  timers.T3570,
		OnFire: fsm.Event{Type: EventT3570Expired},
	}}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleIdentityResolved records the SUCI the IDENTITY RESPONSE
// delivered, stops T3570 (TS 24.501 §5.4.3.4) and returns the UE to
// REGISTRATION-INITIATED so the 5G-AKA flow resumes.
func (d *Dispatcher) handleIdentityResolved(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateIdentificationPending {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.State = UEStateRegistrationInitiated
	next.RANUENGAPID = getI64(ev.Data, "ranUeNgapId")
	next.MobileIdentityKind = getStr(ev.Data, FieldMobileIdentityKind)
	next.MobileIdentityHex = getStr(ev.Data, FieldMobileIdentityHex)
	next.IdentityRetransmits = 0
	next.LastEventAt = now
	return fsm.Action{
		Next:   &next,
		Timers: []fsm.TimerOp{{ID: TimerT3570, Cancel: true}},
	}
}

// handleT3570Expired drives the IDENTITY REQUEST retransmit loop
// (TS 24.501 §5.4.3.6 case b): "The network shall, on the first
// expiry of the timer T3570, retransmit the IDENTITY REQUEST message
// and reset and restart the timer T3570. This retransmission is
// repeated four times, i.e. on the fifth expiry of timer T3570, the
// network shall abort the identification procedure and any ongoing
// 5GMM procedure." The abort lands the UE in REGISTRATION-REJECTED
// (the ongoing procedure was the registration) — retained for audit,
// same convention as the reject path. A fire arriving after the UE
// answered (state moved on) is tolerated as a no-op — the scheduler's
// Cancel is best-effort.
func (d *Dispatcher) handleT3570Expired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateIdentificationPending {
		return fsm.Action{} // stale fire — UE responded or is gone
	}
	now := time.Now().UTC()
	next := *u
	next.LastEventAt = now
	if int(u.IdentityRetransmits) >= timers.NASMaxRetransmit {
		next.State = UEStateRegistrationRejected
		next.IdentityRetransmits = 0
		return fsm.Action{Next: &next}
	}
	next.IdentityRetransmits++
	ops := []fsm.TimerOp{{
		ID:     TimerT3570,
		After:  timers.T3570,
		OnFire: fsm.Event{Type: EventT3570Expired},
	}}
	act := fsm.Action{Next: &next, Timers: ops}
	nas, err := buildIdentityRequestSUCI()
	if err != nil {
		// Encoding an IDENTITY REQUEST is deterministic and cannot fail
		// in practice; if it ever does, keep the timer re-armed so the
		// next expiry retries rather than stalling the retransmit loop.
		slog.Default().Error("gmm: encode IDENTITY REQUEST for T3570 retransmit",
			"ranUeNgapId", u.RANUENGAPID, "err", err)
		return act
	}
	act.Reply = timerFollowUp{
		sendNAS:        nas,
		ranUeNgapID:    u.RANUENGAPID,
		gnbGlobalIDHex: u.GNBGlobalIDHex,
	}
	return act
}
