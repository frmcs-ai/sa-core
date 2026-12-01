// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// deregistration.go — UE-originating de-registration (TS 24.501
// §5.5.2.2) and network-initiated de-registration (TS 24.501 §5.5.2.3,
// TS 23.502 §4.2.2.3.3).
//
// Network-initiated shape: the AMF sends a DEREGISTRATION REQUEST
// (UE terminated) with the re-registration indication chosen by the
// caller, starts T3522 (§5.5.2.3.1), and completes on the UE's
// DEREGISTRATION ACCEPT — "The network shall stop timer T3522 upon
// receipt of the DEREGISTRATION ACCEPT message. The network shall
// enter state 5GMM-DEREGISTERED" (§5.5.2.3.3). T3522 expiry
// retransmits ×NASMaxRetransmit; "on the fifth expiry of timer T3522,
// the de-registration procedure shall be aborted. The network shall
// change to the state 5GMM-DEREGISTERED" (§5.5.2.3.5 case a) — the UE
// is de-registered network-side regardless, riding the same cleanup
// as the implicit de-registration path.
//
// Trigger surfaces: the AMF's admin/debug endpoint (nf/amf/admin.go) —
// operator-initiated de-registration — and the Nudm_UECM
// DeregistrationNotification consumer (nf/amf/internal/nudm), which
// maps the UDM's DeregistrationData reason onto
// DispatchNetworkDeregistration (CM-CONNECTED) or
// DispatchLocalDeregistration (CM-IDLE fallback / AMF takeover).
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

// deregRequestMsgType — TS 24.501 Table 8.2.12.1.1 (Deregistration request,
// UE originating); used to type-guard an inbound message before codec decode.
// The accept is emitted via the generated codec (gennas.DeregistrationAcceptUEOriginating).
const deregRequestMsgType = 0x45

// mtDeregRequestMsgType / mtDeregAcceptMsgType — TS 24.501 Table 9.7.1
// (Deregistration request (UE terminated) 0x47 / accept 0x48, clauses
// 8.2.14 / 8.2.15).
const (
	mtDeregRequestMsgType = 0x47
	mtDeregAcceptMsgType  = 0x48
)

// TimerT3522 — MT DEREGISTRATION REQUEST retransmit timer ID
// (TS 24.501 §10.2 Table 10.2.2).
const TimerT3522 = "T3522"

// De-registration type bits (TS 24.501 §9.11.3.20, network→UE
// direction): bit 4 switch-off is spare ("The network shall set this
// bit to zero"), bit 3 = re-registration required, bits 2..1 = access
// type (01 = 3GPP access).
const (
	deregTypeAccess3GPP    byte = 0x01
	deregTypeReregRequired byte = 0x04
)

// DispatchDeregistration handles a UE-originating DEREGISTRATION
// REQUEST from a REGISTERED UE (TS 24.501 §5.5.2.2):
//
//  1. Release every PDU session the UE holds via Nsmf Release SM
//     Context (TS 23.502 §4.2.2.3.2 step 5 — best-effort; the SMF
//     side is idempotent).
//  2. Report the registered-UE DECREASE to the NSACF — the
//     counterpart of the INCREASE at Registration Accept.
//  3. Answer DEREGISTRATION ACCEPT (unless the De-registration type
//     carries Switch off — §9.11.3.20 octet 1 bit 4 — in which case
//     "the UE shall not expect a response" and none is sent).
//  4. Delete the UE context record — the UDSF is the only place the
//     UE existed, so this IS the context release.
func (d *Dispatcher) DispatchDeregistration(ctx context.Context, amfUeNgapID, ranUeNgapID int64, securePDU []byte) (*Outcome, error) {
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
	if u.State != UEStateRegistered {
		return nil, fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	sec := securityCtxFromUE(u)
	plain, err := UnwrapUplinkSecure(sec, securePDU)
	if err != nil {
		return nil, fmt.Errorf("gmm: unwrap DeregistrationRequest: %w", err)
	}
	if len(plain) < 4 || plain[0] != 0x7e || plain[2] != deregRequestMsgType {
		return nil, fmt.Errorf("gmm: inner is not DeregistrationRequest (% x)", plain[:min3(len(plain), 6)])
	}
	// Table 8.2.12.1.1: octet 4 carries De-registration type (bits
	// 1-4) + ngKSI (bits 5-8). Switch off is §9.11.3.20 octet 1 bit 4.
	switchOff := plain[3]&0x08 != 0

	log := slog.Default()
	log.Info("gmm: UE-originating deregistration",
		"amfUeNgapId", amfUeNgapID, "supi", u.SUPI, "switchOff", switchOff,
		"pduSessions", len(u.PDUSessions))

	// 1 + 2. Release the UE's PDU sessions at the SMF and report the
	// NSAC DECREASE — shared with the implicit de-registration path
	// (TS 24.501 §5.3.7).
	d.releaseUEResources(ctx, u.SUPI, u.PDUSessions, candidateSnssais(u))

	// 3. Build the DEREGISTRATION ACCEPT (UE-originating, Table 8.2.13.1.1 —
	// bare header, no IEs) via the generated NAS codec (codecs/gen/nas),
	// secured under the still-live context BEFORE the record is deleted.
	var acceptWire []byte
	if !switchOff {
		acceptPlain, aerr := (&gennas.DeregistrationAcceptUEOriginating{}).Encode()
		if aerr != nil {
			return nil, fmt.Errorf("gmm: encode DeregistrationAccept: %w", aerr)
		}
		acceptWire, err = WrapDownlinkSecure(sec, SHTIntegrityCiphered, acceptPlain)
		if err != nil {
			return nil, fmt.Errorf("gmm: wrap DeregistrationAccept: %w", err)
		}
	}

	// 4. Context release — remove the UDSF record (and the SUPI
	// index when one was published for the N1N2 path). After this
	// any replica sees the UE as unknown, which is the definition
	// of deregistered in this architecture.
	if err := d.cfg.State.DeleteRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID)); err != nil {
		return nil, fmt.Errorf("gmm: delete UE ctx: %w", err)
	}
	if u.SUPI != "" {
		if err := DeleteSUPIIndex(ctx, d.cfg.State, u.SUPI); err != nil {
			log.Warn("gmm: dereg — SUPI index delete failed (continuing)",
				"supi", u.SUPI, "err", err)
		}
	}

	if switchOff {
		return &Outcome{Kind: OutcomeNone, AMFUENGAPID: amfUeNgapID, RANUENGAPID: ranUeNgapID}, nil
	}
	return &Outcome{
		Kind:        OutcomeDownlinkSecure,
		AMFUENGAPID: amfUeNgapID,
		RANUENGAPID: ranUeNgapID,
		NASPDU:      acceptWire,
	}, nil
}

// releaseUEResources releases a departing UE's network-side
// resources: its SM contexts at the SMF (TS 23.502 §4.2.2.3.2 step 5
// — idempotent on the SMF side) and its per-slice NSAC admission
// slots (the counterpart of the INCREASE at Registration Accept).
// Best-effort throughout: a dead SMF / NSACF must not block the
// de-registration — their own TTLs / callbacks reconcile eventually.
// Shared by the UE-originating (§5.5.2.2) and implicit (§5.3.7)
// de-registration paths.
func (d *Dispatcher) releaseUEResources(ctx context.Context, supi string, sessions []PDUSessionRef, snssais []NssfSnssai) {
	log := slog.Default()
	if d.cfg.Nsmf != nil {
		for _, ps := range sessions {
			if ps.SmContextRef == "" {
				continue
			}
			if err := d.cfg.Nsmf.ReleaseSMContext(ctx, ps.SmContextRef); err != nil {
				log.Warn("gmm: dereg — SMF release failed (continuing)",
					"smContextRef", ps.SmContextRef, "err", err)
			}
		}
	}
	if d.cfg.Nsacf != nil && supi != "" {
		if _, err := d.cfg.Nsacf.UpdateNumOfUEs(ctx, supi, snssais, false); err != nil {
			log.Warn("gmm: dereg — NSACF DECREASE failed (continuing)",
				"supi", supi, "err", err)
		}
	}
}

// --- network-initiated de-registration (TS 24.501 §5.5.2.3) ---

// buildMTDeregistrationRequest renders a DEREGISTRATION REQUEST
// (UE terminated; MT Deregistration Request, TS 24.501 §8.2.14 /
// Table 8.2.14.1.1) via the generated NAS codec (codecs/gen/nas,
// gennas.DeregistrationRequestUETerminated.Encode):
//
//	octet 1: EPD = 0x7E
//	octet 2: SHT = 0 (plain — wrapped in the security envelope)
//	octet 3: MT = 0x47
//	octet 4: De-registration type (low nibble, §9.11.3.20) + spare —
//	         re-registration-required bit + 3GPP access type
//	IE 0x58: 5GMM cause (TV, optional) — "The network may include a
//	         5GMM cause IE to specify the reason" (§5.5.2.3.1)
func buildMTDeregistrationRequest(rereg bool, cause uint8) ([]byte, error) {
	dtype := deregTypeAccess3GPP
	if rereg {
		dtype |= deregTypeReregRequired
	}
	// The codec models octet 4 (De-registration type) as a single-byte
	// carrier; the optional 5GMM cause rides as TV 0x58.
	msg := &gennas.DeregistrationRequestUETerminated{
		DeregistrationType: gennas.FiveGMMCause{Value: dtype},
	}
	if cause != 0 {
		msg.Cause5GMM = &gennas.FiveGMMCause{Value: cause}
	}
	return msg.Encode()
}

// DispatchNetworkDeregistration initiates the network-initiated
// de-registration procedure (TS 24.501 §5.5.2.3.1, TS 23.502
// §4.2.2.3.3) toward a REGISTERED, CM-CONNECTED UE identified by
// SUPI: send DEREGISTRATION REQUEST (UE terminated), arm T3522.
// rereg selects the "re-registration required" indication; cause is
// the optional 5GMM cause (0 = omit the IE).
//
// A CM-IDLE UE is refused with ErrUEInCMIdle — paging composition is
// out of scope for this slice (see configupdate.go package comment;
// the spec's own escape hatch for an unreachable UE is the implicit
// de-registration timer, which stays armed for CM-IDLE UEs).
func (d *Dispatcher) DispatchNetworkDeregistration(ctx context.Context, supi string, rereg bool, cause uint8) error {
	if supi == "" {
		return errors.New("gmm: supi is empty")
	}
	idx, err := ReadSUPIIndex(ctx, d.cfg.State, supi)
	if err != nil {
		return fmt.Errorf("gmm: resolve SUPI %q: %w", supi, err)
	}
	u, err := LoadUECtx(ctx, d.cfg.State, idx.AMFUENGAPID)
	if err != nil {
		return fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.State != UEStateRegistered {
		return fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	if u.CMIdle {
		return ErrUEInCMIdle
	}
	if u.MTDeregPending {
		return errors.New("gmm: a network-initiated de-registration is already in flight")
	}

	plain, err := buildMTDeregistrationRequest(rereg, cause)
	if err != nil {
		return fmt.Errorf("gmm: build MT DeregistrationRequest: %w", err)
	}
	sec := securityCtxFromUE(u)
	wire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, plain)
	if err != nil {
		return fmt.Errorf("gmm: wrap MT DeregistrationRequest: %w", err)
	}

	// Persist + arm T3522 before the send (same rationale as the CUC:
	// a failed send is recovered by the retransmission).
	ev := fsm.Event{
		Type: internalEventMTDeregSent,
		Data: map[string]any{
			"mtDeregRetxPlain": plain,
			"dlCount":          uint32(sec.DLCount + 1),
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(idx.AMFUENGAPID), ev); err != nil {
		return fmt.Errorf("gmm: persist MT-dereg-pending: %w", err)
	}

	if d.downlink == nil {
		return errors.New("gmm: no downlink sender wired")
	}
	if err := d.downlink.SendDownlinkNAS(u.GNBGlobalIDHex, idx.AMFUENGAPID, u.RANUENGAPID, wire); err != nil {
		return fmt.Errorf("gmm: send MT DeregistrationRequest: %w", err)
	}
	slog.Default().Info("gmm: MT Deregistration Request sent",
		"supi", supi, "amfUeNgapId", idx.AMFUENGAPID, "rereg", rereg, "cause", cause)
	return nil
}

// DispatchMTDeregistrationAccept handles the security-wrapped
// DEREGISTRATION ACCEPT (UE terminated) closing a network-initiated
// de-registration. TS 24.501 §5.5.2.3.3: "The network shall stop
// timer T3522 upon receipt of the DEREGISTRATION ACCEPT message. The
// network shall enter state 5GMM-DEREGISTERED" — the tombstoned UDSF
// record IS 5GMM-DEREGISTERED in this architecture (same convention
// as the UE-originating path above). The SBI cleanup (SMF release,
// NSAC DECREASE, SUPI index) mirrors the implicit-dereg path.
func (d *Dispatcher) DispatchMTDeregistrationAccept(ctx context.Context, amfUeNgapID, ranUeNgapID int64, securePDU []byte) (*Outcome, error) {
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
	if u.State != UEStateRegistered {
		return nil, fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	if !u.MTDeregPending {
		return nil, errors.New("gmm: DEREGISTRATION ACCEPT with no MT de-registration in flight")
	}
	sec := securityCtxFromUE(u)
	plain, err := UnwrapUplinkSecure(sec, securePDU)
	if err != nil {
		return nil, fmt.Errorf("gmm: unwrap MT DeregistrationAccept: %w", err)
	}
	if len(plain) < 3 || plain[0] != 0x7e || plain[2] != mtDeregAcceptMsgType {
		return nil, fmt.Errorf("gmm: inner is not DeregistrationAccept-MT (% x)", plain[:min3(len(plain), 6)])
	}

	// Tombstone the record + cancel T3522 atomically with the state
	// write, then run the SBI cleanup outside the per-entity lock.
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventMTDeregComplete}); err != nil {
		return nil, fmt.Errorf("gmm: persist MT-dereg-complete: %w", err)
	}
	d.releaseUEResources(ctx, u.SUPI, u.PDUSessions, candidateSnssais(u))
	if u.SUPI != "" {
		if err := DeleteSUPIIndex(ctx, d.cfg.State, u.SUPI); err != nil {
			slog.Default().Warn("gmm: MT dereg — SUPI index delete failed (continuing)",
				"supi", u.SUPI, "err", err)
		}
	}
	slog.Default().Info("gmm: UE de-registered (network-initiated)",
		"amfUeNgapId", amfUeNgapID, "supi", u.SUPI)
	return &Outcome{Kind: OutcomeNone, AMFUENGAPID: amfUeNgapID, RANUENGAPID: ranUeNgapID}, nil
}

// DispatchLocalDeregistration de-registers a REGISTERED UE locally —
// no NAS toward the UE. Two callers compose onto it, both driven by
// the UDM's DeregistrationNotification (TS 29.503 §5.3.2.3.2):
//
//   - deregReason UE_INITIAL_REGISTRATION: the UE already registered
//     through ANOTHER AMF; this (old) AMF just releases its context
//     (TS 23.502 §4.2.2.2.2 step 14 — the old AMF removes the UE
//     context; there is no UE to signal).
//   - CM-IDLE fallback: DispatchNetworkDeregistration requires
//     CM-CONNECTED (the page-then-send composition is not built; see
//     ErrUEInCMIdle). The spec's outcome — "UE deregistered" — holds
//     regardless of reachability, so the Nudm callback consumer falls
//     back to this local implicit de-registration: tombstone the UDSF
//     record and run the same SBI cleanup as the TS 24.501 §5.3.7
//     implicit de-registration timer expiry (SMF release, NSAC
//     DECREASE, SUPI-index delete). The UE learns it is deregistered
//     at its next contact attempt, exactly as after §5.3.7 expiry.
//
// amfUeNgapID selects the UE context to tear down; 0 means "resolve
// via the SUPI index". A non-zero value matters on takeover: by the
// time the old registration's DeregistrationNotification arrives, the
// SUPI index already points at the NEW context, so resolving by SUPI
// would tombstone the wrong (fresh) registration. The callback URI
// therefore carries the context id of the registration it was minted
// for, and the SUPI index is only deleted while it still points at
// the context being torn down.
func (d *Dispatcher) DispatchLocalDeregistration(ctx context.Context, supi string, amfUeNgapID int64) error {
	if amfUeNgapID == 0 {
		if supi == "" {
			return errors.New("gmm: supi is empty")
		}
		idx, err := ReadSUPIIndex(ctx, d.cfg.State, supi)
		if err != nil {
			return fmt.Errorf("gmm: resolve SUPI %q: %w", supi, err)
		}
		amfUeNgapID = idx.AMFUENGAPID
	}
	entityKey := RecordIDFor(amfUeNgapID)
	reply, err := d.pd.Dispatch(ctx, entityKey, fsm.Event{Type: internalEventLocalDereg})
	if err != nil {
		return fmt.Errorf("gmm: persist local dereg: %w", err)
	}
	// The SBI cleanup is I/O and runs outside the per-entity lock —
	// same shape as the implicit-dereg timer follow-up, except the
	// SUPI index is deleted conditionally (see above).
	if fu, ok := reply.(timerFollowUp); ok && fu.implicitDereg {
		d.releaseUEResources(ctx, fu.supi, fu.pduSessions, fu.snssais)
		if fu.supi != "" {
			if idx, iErr := ReadSUPIIndex(ctx, d.cfg.State, fu.supi); iErr == nil && idx.AMFUENGAPID == amfUeNgapID {
				if dErr := DeleteSUPIIndex(ctx, d.cfg.State, fu.supi); dErr != nil {
					slog.Default().Warn("gmm: local dereg — SUPI index delete failed (continuing)",
						"supi", fu.supi, "err", dErr)
				}
			}
		}
		slog.Default().Info("gmm: UE locally de-registered (UDM-driven)",
			"supi", fu.supi, "amfUeNgapId", amfUeNgapID)
	}
	return nil
}

// handleLocalDereg tombstones a REGISTERED UE record without NAS
// signalling — the UDM-driven local de-registration (see
// DispatchLocalDeregistration). Every supervision timer that may be
// armed for a REGISTERED UE is cancelled; the SBI cleanup rides the
// timerFollowUp reply, identical to handleImplicitDeregExpired. The
// timer cancels are emitted only when a scheduler is wired — without
// one nothing was ever armed (fsm.ErrSchedulerRequired otherwise).
func (d *Dispatcher) handleLocalDereg(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered {
		return fsm.Action{} // unknown / mid-registration — nothing to tear down
	}
	act := fsm.Action{
		Next: fsm.Tombstone,
		Reply: timerFollowUp{
			implicitDereg: true,
			supi:          u.SUPI,
			pduSessions:   append([]PDUSessionRef(nil), u.PDUSessions...),
			snssais:       candidateSnssais(u),
		},
	}
	if d.cfg.Scheduler != nil {
		act.Timers = []fsm.TimerOp{
			{ID: TimerT3513, Cancel: true},
			{ID: TimerMobileReachable, Cancel: true},
			{ID: TimerImplicitDereg, Cancel: true},
			{ID: TimerT3522, Cancel: true},
			{ID: TimerT3555, Cancel: true},
			{ID: TimerT3565, Cancel: true},
		}
	}
	return act
}

// handleMTDeregSent persists the in-flight network-initiated
// de-registration and arms T3522 (TS 24.501 §5.5.2.3.1: "The network
// shall start timer T3522").
func (d *Dispatcher) handleMTDeregSent(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.MTDeregPending = true
	next.MTDeregRetransmits = 0
	next.MTDeregRetxPlain = getBytes(ev.Data, "mtDeregRetxPlain")
	next.DLCount = getU32(ev.Data, "dlCount")
	next.LastEventAt = now
	ops := []fsm.TimerOp{{
		ID:     TimerT3522,
		After:  timers.T3522,
		OnFire: fsm.Event{Type: EventT3522Expired},
	}}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleMTDeregComplete tombstones the UE record (5GMM-DEREGISTERED,
// TS 24.501 §5.5.2.3.3) and cancels T3522. T3513 is cancelled too for
// hygiene — a paging in flight for a departing UE is moot.
func (d *Dispatcher) handleMTDeregComplete(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.MTDeregPending {
		return fsm.Action{}
	}
	return fsm.Action{
		Next: fsm.Tombstone,
		Timers: []fsm.TimerOp{
			{ID: TimerT3522, Cancel: true},
			{ID: TimerT3513, Cancel: true},
		},
	}
}

// handleT3522Expired drives the MT DEREGISTRATION REQUEST retransmit
// loop (TS 24.501 §5.5.2.3.5 case a): "On the first expiry of the
// timer, the network shall retransmit the DEREGISTRATION REQUEST
// message and shall start timer T3522. This retransmission is
// repeated four times, i.e. on the fifth expiry of timer T3522, the
// de-registration procedure shall be aborted. The network shall
// change to the state 5GMM-DEREGISTERED" — on the final expiry the UE
// is de-registered anyway: tombstone + the same SBI cleanup as the
// implicit de-registration path (carried by the follow-up reply).
func (d *Dispatcher) handleT3522Expired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.MTDeregPending {
		return fsm.Action{} // stale fire — UE accepted or is gone
	}
	now := time.Now().UTC()
	if int(u.MTDeregRetransmits) >= timers.NASMaxRetransmit {
		return fsm.Action{
			Next:   fsm.Tombstone,
			Timers: []fsm.TimerOp{{ID: TimerT3513, Cancel: true}},
			Reply: timerFollowUp{
				implicitDereg: true,
				supi:          u.SUPI,
				pduSessions:   append([]PDUSessionRef(nil), u.PDUSessions...),
				snssais:       candidateSnssais(u),
			},
		}
	}
	next := *u
	next.LastEventAt = now
	sec := securityCtxFromUE(u)
	wire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, u.MTDeregRetxPlain)
	if err != nil {
		slog.Default().Warn("gmm: T3522 retransmit wrap failed",
			"amfUeNgapId", u.AMFUENGAPID, "err", err)
		wire = nil
	}
	next.MTDeregRetransmits++
	next.DLCount = sec.DLCount + 1
	ops := []fsm.TimerOp{{
		ID:     TimerT3522,
		After:  timers.T3522,
		OnFire: fsm.Event{Type: EventT3522Expired},
	}}
	act := fsm.Action{Next: &next, Timers: ops}
	if wire != nil {
		act.Reply = timerFollowUp{sendNAS: wire, ranUeNgapID: u.RANUENGAPID, gnbGlobalIDHex: u.GNBGlobalIDHex}
	}
	return act
}
