// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// handover.go — the 5GMM side of inter-gNB (intra-AMF) N2 handover
// (TS 38.413 §8.4, TS 23.502 §4.9.1.3). The NGAP layer decodes the
// wire PDUs and calls the Dispatch* surfaces here; every state
// transition is a pure fsm handler persisted through the
// PersistentDispatcher, so any AMF replica can pick up an in-flight
// handover from UDSF.
//
// Phase model (persisted in UECtx.HandoverPhase):
//
//	""                → no handover in flight
//	PREPARING         → HANDOVER REQUIRED accepted, HANDOVER REQUEST
//	                    sent to the target (TS 38.413 §8.4.1.2 /
//	                    §8.4.2.2); THandoverPrep armed.
//	EXECUTING         → HANDOVER REQUEST ACKNOWLEDGE received,
//	                    HANDOVER COMMAND sent to the source
//	                    (TS 38.413 §8.4.1.2); TRelocOverall armed.
//	RELEASING-SOURCE  → HANDOVER NOTIFY received — the UE is at the
//	                    target (TS 38.413 §8.4.3.2); the UECtx now
//	                    points at the target gNB and a UE CONTEXT
//	                    RELEASE COMMAND is on its way to the source
//	                    (TS 38.413 §8.3.3.2); TWaitUECtxRelease armed.
//
// All three guard timers are implementation-choice constants from
// infra/timers (the spec's TNGRELOCprep / TNGRELOCoverall live in the
// NG-RAN node; the AMF-side guards keep a stateless CNF from leaking
// half-finished handovers). Expiry handlers reload state through the
// PersistentDispatcher and treat stale fires as no-ops via the phase
// field.
package gmm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// Handover phases — see the package comment for the lifecycle.
const (
	HOPhaseNone            = ""
	HOPhasePreparing       = "PREPARING"
	HOPhaseExecuting       = "EXECUTING"
	HOPhaseReleasingSource = "RELEASING-SOURCE"
)

// Timer IDs — stable strings, same convention as TimerT3560.
const (
	// TimerTHandoverPrep guards HANDOVER REQUIRED → HANDOVER REQUEST
	// ACKNOWLEDGE (implementation-choice guard; the spec-side
	// TNGRELOCprep runs in the source NG-RAN node, TS 38.413 §8.4.1.2).
	TimerTHandoverPrep = "THANDOVER-PREP"
	// TimerTRelocOverall guards HANDOVER COMMAND → HANDOVER NOTIFY
	// (implementation-choice guard; the spec-side TNGRELOCoverall runs
	// in the source NG-RAN node, TS 38.413 §8.4.1.2).
	TimerTRelocOverall = "TRELOC-OVERALL"
	// TimerTWaitUECtxRelease guards UE CONTEXT RELEASE COMMAND →
	// UE CONTEXT RELEASE COMPLETE toward the source gNB (TS 38.413
	// §8.3.3.2).
	TimerTWaitUECtxRelease = "TWAIT-UECTX-RELEASE"
)

// HandoverSignaller is the NGAP send surface the handover timer
// expiries need (implemented by *ngap.Server; declared locally so gmm
// stays free of an NGAP import — same convention as Pager /
// DownlinkSender). Sends are best-effort: the state transition has
// already persisted when these run.
type HandoverSignaller interface {
	// SendHandoverPreparationFailure emits TS 38.413 §9.2.3.3 toward
	// the source gNB (unsuccessful outcome of Handover Preparation,
	// §8.4.1.3).
	SendHandoverPreparationFailure(gnbGlobalIDHex string, amfUeNgapID, ranUeNgapID int64) error
	// SendUEContextReleaseCommand emits TS 38.413 §9.2.2.5 toward the
	// given gNB (AMF-initiated UE Context Release, §8.3.3.2).
	SendUEContextReleaseCommand(gnbGlobalIDHex string, amfUeNgapID, ranUeNgapID int64, cancelled bool) error
}

// SetHandoverSignaller wires the NGAP handover-abort surface after
// construction — same late-bound set-once convention as SetPager.
func (d *Dispatcher) SetHandoverSignaller(s HandoverSignaller) { d.hoSignal = s }

// HOAdmittedSession is one PDU session the target gNB admitted in the
// HANDOVER REQUEST ACKNOWLEDGE (TS 38.413 §9.2.3.5). N2SmInfo is the
// PDU Session Resource Setup Response Transfer (TS 38.413 §9.3.4.2)
// the NGAP layer re-encoded from the target's Handover Request
// Acknowledge Transfer, ready for the SMF's Update SM Context surface.
type HOAdmittedSession struct {
	PDUSessionID int    `json:"pduSessionId"`
	N2SmInfo     []byte `json:"n2SmInfo,omitempty"`
}

// HOSessionInfo is one PDU session the AMF asks the target to prepare
// in the HANDOVER REQUEST (TS 38.413 §9.2.3.4) — the persisted
// establishment-time N2 setup transfer carries the (unchanged) UPF UL
// tunnel endpoint.
type HOSessionInfo struct {
	PDUSessionID int
	SST          uint8
	SD           []byte
	// Transfer is the PDU Session Resource Setup Request Transfer
	// (TS 38.413 §9.3.4.1) blob recorded at establishment.
	Transfer []byte
}

// HandoverRequiredResult is what the NGAP layer needs to build the
// HANDOVER REQUEST (TS 38.413 §9.2.3.4) after the PREPARING state has
// been persisted.
type HandoverRequiredResult struct {
	// NCC + NH — the fresh {NH, NCC} pair for the Security Context IE
	// (TS 38.413 §9.3.1.88), derived per TS 33.501 §6.9.2.3.3 / §A.10.
	NCC uint8
	NH  []byte
	// Sessions being handed over (order = HANDOVER REQUIRED order).
	Sessions []HOSessionInfo
	// Selected NAS algorithm IDs — the UE Security Capabilities IE is
	// reconstructed from these (simplification: the full UE-reported
	// capability bitmap is not persisted at registration).
	IntAlgID uint8
	EncAlgID uint8
	// AllowedNssaiJSON — the NSSF answer persisted at registration
	// ("" when the AMF ran without NSSF).
	AllowedNssaiJSON string
	// UE-AMBR is the provisioned Nudm_SDM subscription value persisted
	// at registration and reused for the mandatory Handover Request IE.
	UEAggregateMaximumBitRateUL uint64
	UEAggregateMaximumBitRateDL uint64
}

// hoPrepReply is the fsm.Action.Reply payload handleHOPrepare emits so
// DispatchHandoverRequired can hand the derived security material to
// the NGAP layer without re-reading UDSF.
type hoPrepReply struct {
	result HandoverRequiredResult
}

// HandoverPeerInfo identifies the "other side" of an in-flight
// handover for the NGAP layer's sends.
type HandoverPeerInfo struct {
	Phase             string
	SourceGnbIDHex    string
	SourceRANUENGAPID int64
	TargetGnbIDHex    string
	TargetRANUENGAPID int64
	SUPI              string
}

// ErrNoHandover is returned by Dispatch* surfaces when the UE has no
// handover in the phase the caller expects — either a stale/duplicate
// NGAP message or a race with a guard-timer abort.
var ErrNoHandover = errors.New("gmm: no handover in the expected phase")

// deriveNextHop implements the NH derivation function (TS 33.501
// §A.10): NH = KDF(K_AMF, FC=0x6F || P0=SYNC-input || L0=0x00 0x20),
// where SYNC-input is the initial KgNB for the first derivation and
// the previous NH afterwards.
func deriveNextHop(kamf, syncInput []byte) ([]byte, error) {
	if len(kamf) != 32 {
		return nil, fmt.Errorf("gmm: KAMF len=%d, want 32", len(kamf))
	}
	if len(syncInput) != 32 {
		return nil, fmt.Errorf("gmm: NH SYNC-input len=%d, want 32", len(syncInput))
	}
	s := make([]byte, 0, 1+32+2)
	s = append(s, 0x6F)
	s = append(s, syncInput...)
	s = append(s, 0x00, 0x20)
	return mmt_crypto.KDF(kamf, s), nil
}

// nextNHChain advances the UE's {NH, NCC} pair for one N2 handover:
// "the source AMF shall increment its locally kept NCC value by one
// and compute a fresh NH from its stored data using the function
// defined in Annex A.10" (TS 33.501 §6.9.2.3.3). The first derivation
// anchors the chain on an initial KgNB per TS 33.501 §A.9.
//
// Honest simplification: this AMF has no Initial Context Setup
// procedure, so no KgNB was ever delivered to the source gNB; the
// chain anchor uses the UL NAS COUNT at first-handover time rather
// than the COUNT of a real initial AS context activation. The chain
// itself (A.10, NCC increments) is spec-faithful.
func nextNHChain(u *UECtx) (ncc uint8, nh []byte, err error) {
	syncInput := u.NH
	if len(syncInput) == 0 {
		// First handover for this UE: anchor on an initial KgNB
		// (TS 33.501 §A.9, 3GPP access).
		kgnb, err := mmt_crypto.ConvA9(u.KAMF, u.ULCount, 1)
		if err != nil {
			return 0, nil, fmt.Errorf("gmm: derive initial KgNB: %w", err)
		}
		syncInput = kgnb
	}
	nh, err = deriveNextHop(u.KAMF, syncInput)
	if err != nil {
		return 0, nil, err
	}
	// NCC is a 3-bit counter on the wire (TS 38.413 §9.3.1.88
	// NextHopChainingCount INTEGER (0..7)).
	return (u.NCC + 1) & 0x07, nh, nil
}

// --- Dispatch surfaces (NGAP → gmm) ---

// DispatchHandoverRequired validates and persists the preparation
// phase for a HANDOVER REQUIRED (TS 38.413 §8.4.1.2): the UE must be
// REGISTERED on the claimed source gNB with no handover in flight, and
// at least one of the listed PDU sessions must carry a recorded N2
// setup transfer (the target cannot prepare a session the AMF cannot
// describe). On success the PREPARING phase + THandoverPrep are
// persisted BEFORE the caller performs any I/O toward the target.
func (d *Dispatcher) DispatchHandoverRequired(
	ctx context.Context,
	amfUeNgapID, ranUeNgapID int64,
	sourceGnbIDHex, targetGnbIDHex string,
	sourceToTarget []byte,
	pduSessionIDs []int,
) (*HandoverRequiredResult, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.State != UEStateRegistered {
		return nil, fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	if u.HandoverPhase != HOPhaseNone {
		// "There is only one Handover Preparation procedure ongoing at
		// the same time for a certain UE" (TS 38.413 §8.4.1.1).
		return nil, fmt.Errorf("gmm: handover already in flight (phase=%s)", u.HandoverPhase)
	}
	if u.GNBGlobalIDHex != sourceGnbIDHex {
		return nil, fmt.Errorf("gmm: HANDOVER REQUIRED from gNB %s but UE is served by %s",
			sourceGnbIDHex, u.GNBGlobalIDHex)
	}
	if u.RANUENGAPID != ranUeNgapID {
		return nil, fmt.Errorf("gmm: RAN-UE-NGAP-ID %d does not match stored %d",
			ranUeNgapID, u.RANUENGAPID)
	}
	if len(u.KAMF) != 32 {
		return nil, errors.New("gmm: UE has no KAMF — cannot build the Security Context IE")
	}
	// Only sessions with a recorded establishment-time N2 setup
	// transfer can be described to the target.
	includable := make([]int, 0, len(pduSessionIDs))
	for _, psi := range pduSessionIDs {
		for _, s := range u.PDUSessions {
			if s.PDUSessionID == psi && len(s.N2SetupTransfer) > 0 {
				includable = append(includable, psi)
				break
			}
		}
	}
	if len(includable) == 0 {
		return nil, fmt.Errorf("gmm: none of the %d listed PDU sessions has a recorded N2 setup transfer", len(pduSessionIDs))
	}

	ev := fsm.Event{
		Type: internalEventHOPrepare,
		Data: map[string]any{
			"targetGnbIdHex": targetGnbIDHex,
			"container":      sourceToTarget,
			"psis":           includable,
		},
	}
	reply, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev)
	if err != nil {
		return nil, fmt.Errorf("gmm: persist HO-PREPARING: %w", err)
	}
	pr, ok := reply.(hoPrepReply)
	if !ok {
		return nil, ErrNoHandover // handler no-op'd (racing state change)
	}
	return &pr.result, nil
}

// DispatchHandoverRequestAck persists the execution phase for a
// HANDOVER REQUEST ACKNOWLEDGE (TS 38.413 §8.4.2.2): the target's
// RAN-UE-NGAP-ID and admitted-session tunnels land in the UECtx,
// THandoverPrep stops and TRelocOverall starts — persisted BEFORE the
// caller sends the HANDOVER COMMAND to the source (§8.4.1.2). Returns
// the source-side identity for that send.
func (d *Dispatcher) DispatchHandoverRequestAck(
	ctx context.Context,
	amfUeNgapID, targetRanUeNgapID int64,
	targetGnbIDHex string,
	admitted []HOAdmittedSession,
) (*HandoverPeerInfo, error) {
	u, err := d.loadHandoverUE(ctx, amfUeNgapID, HOPhasePreparing)
	if err != nil {
		return nil, err
	}
	if u.HOTargetGnbIDHex != targetGnbIDHex {
		return nil, fmt.Errorf("gmm: HANDOVER REQUEST ACKNOWLEDGE from gNB %s but target is %s",
			targetGnbIDHex, u.HOTargetGnbIDHex)
	}
	ev := fsm.Event{
		Type: internalEventHOExecute,
		Data: map[string]any{
			"targetRanUeNgapId": targetRanUeNgapID,
			"admitted":          admitted,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist HO-EXECUTING: %w", err)
	}
	return peerInfo(u), nil
}

// DispatchHandoverFailure aborts the preparation on a HANDOVER
// FAILURE from the target (TS 38.413 §8.4.2.3): the handover state is
// cleared, THandoverPrep cancelled, the UE stays on the source.
// Returns the source-side identity so the caller can emit the
// HANDOVER PREPARATION FAILURE (§8.4.1.3).
func (d *Dispatcher) DispatchHandoverFailure(ctx context.Context, amfUeNgapID int64) (*HandoverPeerInfo, error) {
	u, err := d.loadHandoverUE(ctx, amfUeNgapID, HOPhasePreparing)
	if err != nil {
		return nil, err
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventHOAbort}); err != nil {
		return nil, fmt.Errorf("gmm: persist HO abort: %w", err)
	}
	return peerInfo(u), nil
}

// DispatchHandoverNotify switches the UE to the target on a HANDOVER
// NOTIFY (TS 38.413 §8.4.3.2 — "the UE has been identified in the
// target cell and the NG-based handover has been successfully
// completed"): the UECtx's serving gNB / RAN-UE-NGAP-ID flip to the
// target, TRelocOverall stops, TWaitUECtxRelease starts — persisted
// BEFORE the SMF updates and the UE CONTEXT RELEASE COMMAND toward
// the source. The SMF path-switch (TS 23.502 §4.9.1.3.3 step 7,
// Nsmf_PDUSession_UpdateSMContext per handed-over PDU session) runs
// here, after the persist, best-effort per session.
func (d *Dispatcher) DispatchHandoverNotify(ctx context.Context, amfUeNgapID, targetRanUeNgapID int64, targetGnbIDHex string) (*HandoverPeerInfo, error) {
	u, err := d.loadHandoverUE(ctx, amfUeNgapID, HOPhaseExecuting)
	if err != nil {
		return nil, err
	}
	if u.HOTargetGnbIDHex != targetGnbIDHex {
		return nil, fmt.Errorf("gmm: HANDOVER NOTIFY from gNB %s but target is %s",
			targetGnbIDHex, u.HOTargetGnbIDHex)
	}
	ev := fsm.Event{
		Type: internalEventHONotifySwitch,
		Data: map[string]any{"targetRanUeNgapId": targetRanUeNgapID},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist HO switch: %w", err)
	}

	// SMF updates — after the persist, outside the per-entity lock.
	d.updateSMContextsAfterHandover(ctx, u)

	// Refresh the SUPI index so SBI-side downlinks address the new
	// RAN-UE-NGAP-ID.
	if u.SUPI != "" {
		if err := WriteSUPIIndex(ctx, d.cfg.State, u.SUPI, UEIndex{
			AMFUENGAPID: amfUeNgapID, RANUENGAPID: targetRanUeNgapID,
			GNBGlobalIDHex: targetGnbIDHex, // the UE now lives on the target
		}); err != nil {
			slog.Default().Warn("gmm: handover — SUPI index refresh failed (continuing)",
				"supi", u.SUPI, "err", err)
		}
	}
	return peerInfo(u), nil
}

// updateSMContextsAfterHandover pushes the target gNB's DL tunnel to
// the SMF for every admitted PDU session (TS 23.502 §4.9.1.3.3 step 7).
// Best-effort: a failed update leaves that session's N3 downlink on
// the source gNB until the next SM interaction — logged, not fatal,
// because the NGAP-side handover has already completed.
func (d *Dispatcher) updateSMContextsAfterHandover(ctx context.Context, u *UECtx) {
	log := slog.Default()
	if d.cfg.Nsmf == nil {
		if len(u.HOAdmitted) > 0 {
			log.Warn("gmm: handover complete but Nsmf not wired — N3 path switch skipped",
				"amfUeNgapId", u.AMFUENGAPID)
		}
		return
	}
	for _, adm := range u.HOAdmitted {
		if len(adm.N2SmInfo) == 0 {
			continue
		}
		ref := u.SMContextRef(adm.PDUSessionID)
		if ref == "" {
			log.Warn("gmm: handover — admitted PDU session has no SM context ref",
				"amfUeNgapId", u.AMFUENGAPID, "pduSessionId", adm.PDUSessionID)
			continue
		}
		if err := d.cfg.Nsmf.UpdateSMContextN2(ctx, ref, adm.N2SmInfo); err != nil {
			log.Warn("gmm: handover — SMF UpdateSMContext failed (N3 downlink stays on source)",
				"amfUeNgapId", u.AMFUENGAPID, "pduSessionId", adm.PDUSessionID, "err", err)
			continue
		}
		log.Info("gmm: handover — SMF notified of target DL tunnel",
			"amfUeNgapId", u.AMFUENGAPID, "pduSessionId", adm.PDUSessionID, "smContextRef", ref)
	}
}

// DispatchHandoverCancel tears down an in-flight preparation or
// prepared handover on a HANDOVER CANCEL from the source (TS 38.413
// §8.4.5.2): handover state cleared, guard timers cancelled, UE stays
// on the source. Returns the target-side identity so the caller can
// release the target's prepared resources and acknowledge the source.
func (d *Dispatcher) DispatchHandoverCancel(ctx context.Context, amfUeNgapID, ranUeNgapID int64, sourceGnbIDHex string) (*HandoverPeerInfo, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	// Cancellation covers "an ongoing handover preparation or an
	// already prepared handover" (TS 38.413 §8.4.5.1) — PREPARING or
	// EXECUTING. After HANDOVER NOTIFY the UE is at the target and the
	// source can no longer cancel.
	if u.HandoverPhase != HOPhasePreparing && u.HandoverPhase != HOPhaseExecuting {
		return nil, ErrNoHandover
	}
	if u.HOSourceGnbIDHex != sourceGnbIDHex {
		return nil, fmt.Errorf("gmm: HANDOVER CANCEL from gNB %s but source is %s",
			sourceGnbIDHex, u.HOSourceGnbIDHex)
	}
	if u.HOSourceRANUENGAPID != ranUeNgapID {
		return nil, fmt.Errorf("gmm: HANDOVER CANCEL RAN-UE-NGAP-ID %d does not match stored %d",
			ranUeNgapID, u.HOSourceRANUENGAPID)
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventHOAbort}); err != nil {
		return nil, fmt.Errorf("gmm: persist HO cancel: %w", err)
	}
	return peerInfo(u), nil
}

// DispatchHandoverSourceReleased closes the handover on the source's
// UE CONTEXT RELEASE COMPLETE (TS 38.413 §8.3.3.2): the handover
// bookkeeping is cleared and TWaitUECtxRelease cancelled.
func (d *Dispatcher) DispatchHandoverSourceReleased(ctx context.Context, amfUeNgapID int64) error {
	if _, err := d.loadHandoverUE(ctx, amfUeNgapID, HOPhaseReleasingSource); err != nil {
		return err
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventHOSourceReleased}); err != nil {
		return fmt.Errorf("gmm: persist HO source released: %w", err)
	}
	return nil
}

// LookupHandoverRelay exposes the in-flight handover's peer identities
// to the NGAP layer — used to relay UPLINK RAN STATUS TRANSFER to the
// target as DOWNLINK RAN STATUS TRANSFER (TS 38.413 §8.4.6 / §8.4.7).
func (d *Dispatcher) LookupHandoverRelay(ctx context.Context, amfUeNgapID int64) (*HandoverPeerInfo, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	return peerInfo(u), nil
}

// loadHandoverUE loads the UECtx and checks the handover phase.
func (d *Dispatcher) loadHandoverUE(ctx context.Context, amfUeNgapID int64, wantPhase string) (*UECtx, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.HandoverPhase != wantPhase {
		return nil, ErrNoHandover
	}
	return u, nil
}

func peerInfo(u *UECtx) *HandoverPeerInfo {
	return &HandoverPeerInfo{
		Phase:             u.HandoverPhase,
		SourceGnbIDHex:    u.HOSourceGnbIDHex,
		SourceRANUENGAPID: u.HOSourceRANUENGAPID,
		TargetGnbIDHex:    u.HOTargetGnbIDHex,
		TargetRANUENGAPID: u.HOTargetRANUENGAPID,
		SUPI:              u.SUPI,
	}
}

// --- pure fsm handlers ---

// handleHOPrepare persists the PREPARING phase for a validated
// HANDOVER REQUIRED and arms THandoverPrep. The fresh {NH, NCC} pair
// (TS 33.501 §6.9.2.3.3) is derived here — pure CPU work — and both
// persisted (so a peer replica resumes the same chain) and returned
// via the reply for the HANDOVER REQUEST's Security Context IE.
func (d *Dispatcher) handleHOPrepare(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || u.HandoverPhase != HOPhaseNone {
		return fsm.Action{} // stale trigger
	}
	ncc, nh, err := nextNHChain(u)
	if err != nil {
		slog.Default().Warn("gmm: NH chain derivation failed — handover not started",
			"amfUeNgapId", u.AMFUENGAPID, "err", err)
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.HandoverPhase = HOPhasePreparing
	next.HOSourceGnbIDHex = u.GNBGlobalIDHex
	next.HOSourceRANUENGAPID = u.RANUENGAPID
	next.HOTargetGnbIDHex = getStr(ev.Data, "targetGnbIdHex")
	next.HOSourceToTargetContainer = getBytes(ev.Data, "container")
	next.HOPDUSessionIDs = getInts(ev.Data, "psis")
	next.NCC = ncc
	next.NH = nh
	next.LastEventAt = now

	sessions := make([]HOSessionInfo, 0, len(next.HOPDUSessionIDs))
	for _, psi := range next.HOPDUSessionIDs {
		for _, s := range u.PDUSessions {
			if s.PDUSessionID == psi {
				sessions = append(sessions, HOSessionInfo{
					PDUSessionID: psi,
					SST:          s.SST,
					SD:           append([]byte(nil), s.SD...),
					Transfer:     append([]byte(nil), s.N2SetupTransfer...),
				})
				break
			}
		}
	}

	ops := []fsm.TimerOp{{
		ID:     TimerTHandoverPrep,
		After:  timers.THandoverPrep,
		OnFire: fsm.Event{Type: EventTHandoverPrepExpired},
	}}
	return fsm.Action{
		Next:   &next,
		Timers: ops,
		Reply: hoPrepReply{result: HandoverRequiredResult{
			NCC:                         ncc,
			NH:                          nh,
			Sessions:                    sessions,
			IntAlgID:                    u.IntAlgID,
			EncAlgID:                    u.EncAlgID,
			AllowedNssaiJSON:            u.AllowedNssaiJSON,
			UEAggregateMaximumBitRateUL: u.UEAggregateMaximumBitRateUL,
			UEAggregateMaximumBitRateDL: u.UEAggregateMaximumBitRateDL,
		}},
	}
}

// handleHOExecute persists the EXECUTING phase on the target's
// HANDOVER REQUEST ACKNOWLEDGE: stop THandoverPrep, start
// TRelocOverall, record the target-assigned RAN-UE-NGAP-ID and the
// admitted sessions' DL tunnels for the SMF update at NOTIFY time.
func (d *Dispatcher) handleHOExecute(u *UECtx, ev fsm.Event) fsm.Action {
	if u.HandoverPhase != HOPhasePreparing {
		return fsm.Action{} // stale — aborted or already progressed
	}
	now := time.Now().UTC()
	next := *u
	next.HOTargetRANUENGAPID = getI64(ev.Data, "targetRanUeNgapId")
	if adm, ok := ev.Data["admitted"].([]HOAdmittedSession); ok {
		next.HOAdmitted = append([]HOAdmittedSession(nil), adm...)
	}
	next.HandoverPhase = HOPhaseExecuting
	next.LastEventAt = now
	ops := []fsm.TimerOp{
		{ID: TimerTHandoverPrep, Cancel: true},
		{
			ID:     TimerTRelocOverall,
			After:  timers.TRelocOverall,
			OnFire: fsm.Event{Type: EventTRelocOverallExpired},
		},
	}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleHONotifySwitch flips the UECtx to the target gNB on HANDOVER
// NOTIFY: the target becomes the serving gNB (new RAN-UE-NGAP-ID
// association), TRelocOverall stops, and TWaitUECtxRelease guards the
// source-side UE Context Release (TS 38.413 §8.3.3.2).
func (d *Dispatcher) handleHONotifySwitch(u *UECtx, ev fsm.Event) fsm.Action {
	if u.HandoverPhase != HOPhaseExecuting {
		return fsm.Action{} // stale — aborted or never commanded
	}
	now := time.Now().UTC()
	targetRan := getI64(ev.Data, "targetRanUeNgapId")
	if targetRan == 0 {
		targetRan = u.HOTargetRANUENGAPID
	}
	next := *u
	next.GNBGlobalIDHex = u.HOTargetGnbIDHex
	next.RANUENGAPID = targetRan
	next.HOTargetRANUENGAPID = targetRan
	next.HandoverPhase = HOPhaseReleasingSource
	next.LastEventAt = now
	ops := []fsm.TimerOp{
		{ID: TimerTRelocOverall, Cancel: true},
		{
			ID:     TimerTWaitUECtxRelease,
			After:  timers.TWaitUECtxRelease,
			OnFire: fsm.Event{Type: EventTWaitUECtxReleaseExpired},
		},
	}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleHOSourceReleased closes the handover on UE CONTEXT RELEASE
// COMPLETE from the source: clear the bookkeeping, stop the guard.
func (d *Dispatcher) handleHOSourceReleased(u *UECtx, _ fsm.Event) fsm.Action {
	if u.HandoverPhase != HOPhaseReleasingSource {
		return fsm.Action{} // stale
	}
	now := time.Now().UTC()
	next := *u
	clearHandover(&next)
	next.LastEventAt = now
	return fsm.Action{
		Next:   &next,
		Timers: []fsm.TimerOp{{ID: TimerTWaitUECtxRelease, Cancel: true}},
	}
}

// handleHOAbort clears an in-flight preparation/execution (HANDOVER
// FAILURE from the target, HANDOVER CANCEL from the source, or a
// failed send toward the target). The UE stays on the source — the
// pre-NOTIFY UECtx never stopped pointing at it. NCC/NH stay advanced:
// a chained-but-unused {NH, NCC} pair is still fresh (TS 33.501
// §6.9.2.3.3 — the chain never reuses an NH).
func (d *Dispatcher) handleHOAbort(u *UECtx, _ fsm.Event) fsm.Action {
	if u.HandoverPhase != HOPhasePreparing && u.HandoverPhase != HOPhaseExecuting {
		return fsm.Action{} // stale
	}
	now := time.Now().UTC()
	next := *u
	clearHandover(&next)
	next.LastEventAt = now
	return fsm.Action{
		Next: &next,
		Timers: []fsm.TimerOp{
			{ID: TimerTHandoverPrep, Cancel: true},
			{ID: TimerTRelocOverall, Cancel: true},
		},
	}
}

// handleTHandoverPrepExpired aborts a preparation the target never
// answered: clear the handover, tell the source the preparation
// failed (TS 38.413 §8.4.1.3) and release whatever the target may have
// prepared (§8.3.3). Stale fires (Ack won the race) are no-ops.
func (d *Dispatcher) handleTHandoverPrepExpired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.HandoverPhase != HOPhasePreparing {
		return fsm.Action{} // stale fire
	}
	now := time.Now().UTC()
	next := *u
	clearHandover(&next)
	next.LastEventAt = now
	return fsm.Action{
		Next: &next,
		Reply: timerFollowUp{
			hoPrepFailure:   true,
			hoSourceGnb:     u.HOSourceGnbIDHex,
			hoSourceRanID:   u.HOSourceRANUENGAPID,
			hoReleaseTarget: true,
			hoTargetGnb:     u.HOTargetGnbIDHex,
			hoTargetRanID:   u.HOTargetRANUENGAPID,
		},
	}
}

// handleTRelocOverallExpired gives up on a commanded handover the
// target never confirmed: the UE stays on the source (the UECtx never
// switched), the target's prepared resources are released. The
// source's own TNGRELOCoverall supervises its side independently
// (TS 38.413 §8.4.1.2). Stale fires (NOTIFY won the race) are no-ops.
func (d *Dispatcher) handleTRelocOverallExpired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.HandoverPhase != HOPhaseExecuting {
		return fsm.Action{} // stale fire
	}
	now := time.Now().UTC()
	next := *u
	clearHandover(&next)
	next.LastEventAt = now
	return fsm.Action{
		Next: &next,
		Reply: timerFollowUp{
			hoReleaseTarget: true,
			hoTargetGnb:     u.HOTargetGnbIDHex,
			hoTargetRanID:   u.HOTargetRANUENGAPID,
		},
	}
}

// handleTWaitUECtxReleaseExpired closes the handover bookkeeping when
// the source never confirmed the UE Context Release: local cleanup
// only — the UE is already served by the target and the source
// association is presumed gone (its Recv-loop teardown releases the
// per-conn state independently). Stale fires are no-ops.
func (d *Dispatcher) handleTWaitUECtxReleaseExpired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.HandoverPhase != HOPhaseReleasingSource {
		return fsm.Action{} // stale fire
	}
	now := time.Now().UTC()
	next := *u
	clearHandover(&next)
	next.LastEventAt = now
	return fsm.Action{Next: &next}
}

// clearHandover resets every handover field except the {NH, NCC}
// chain, which persists across handovers by design (TS 33.501
// §6.9.2.3.3).
func clearHandover(u *UECtx) {
	u.HandoverPhase = HOPhaseNone
	u.HOSourceGnbIDHex = ""
	u.HOTargetGnbIDHex = ""
	u.HOSourceRANUENGAPID = 0
	u.HOTargetRANUENGAPID = 0
	u.HOSourceToTargetContainer = nil
	u.HOPDUSessionIDs = nil
	u.HOAdmitted = nil
}

func getInts(m map[string]any, k string) []int {
	if v, ok := m[k]; ok {
		if xs, ok := v.([]int); ok {
			return append([]int(nil), xs...)
		}
	}
	return nil
}
