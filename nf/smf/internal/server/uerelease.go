// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// UE-requested PDU session release — TS 24.501 §6.4.3 and TS 23.502
// §4.3.4.2. The UE sends PDU SESSION RELEASE REQUEST through the AMF's
// Update SM Context call. On acceptance, TS 24.501 §6.4.3.3 requires the
// SMF to perform the network-requested procedure of §6.3.3: release the
// session resources, send PDU SESSION RELEASE COMMAND, start T3592, and
// retain only the residual SM context needed to correlate/retransmit the
// command until RELEASE COMPLETE or the fifth T3592 expiry.
//
// This path is intentionally separate from Nsmf Release SM Context.
// TS 29.502 §5.2.2.4.1 says that operation releases the SM context
// without signalling toward the UE or 5G-AN, so it must never be used as
// a shortcut for this NAS procedure.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// handleReleaseRequest accepts a UE PDU SESSION RELEASE REQUEST relayed
// as UpdateSmContext.n1SmMsg. TS 24.501 §6.3.3.2 requires the RELEASE
// COMMAND to carry the PTI of the UE request that triggered it; a release
// initiated by the network itself would use PTI 0 instead.
func (h *Handlers) handleReleaseRequest(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext, raw []byte) {
	decoded, err := nas.DecodeNASMessage(raw)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"PDU SESSION RELEASE REQUEST decode: "+err.Error())
		return
	}
	req, ok := decoded.(*nas.PDUSessionReleaseRequest)
	if !ok {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"n1SmMsg is not a PDU SESSION RELEASE REQUEST")
		return
	}
	if int(req.PDUSessionID) != smCtx.PDUSessionID {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			fmt.Sprintf("PDU session ID %d does not match SM context %d", req.PDUSessionID, smCtx.PDUSessionID))
		return
	}

	// TS 24.501 §6.3.3.5 c): another UE release request colliding with
	// an outstanding RELEASE COMMAND does not start a second procedure.
	// The durable command and its T3592 continue unchanged. In particular,
	// do not repeat N4/policy/IP/NSAC teardown or accounting.
	if smCtx.PendingProc == pendingRelease {
		h.logger.Info("smf: UE RELEASE REQUEST collided with outstanding RELEASE COMMAND — existing procedure continues",
			"ref", ref, "pti", req.PTI)
		h.writeUpdated(w, nil)
		return
	}

	cmd, err := buildReleaseCommand(uint8(smCtx.PDUSessionID), req.PTI, gsmCauseRegularDeactivation)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"build PDU SESSION RELEASE COMMAND: "+err.Error())
		return
	}

	// Resource teardown is compensation-like work: once the UE's valid
	// request is accepted it must finish even if the AMF abandons this SBI
	// request. The same bounded detached context covers teardown and the
	// durable RELEASE marker, so a cancelled HTTP context cannot leave a
	// live-looking SM record after the resources have been released.
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()

	// Release supersedes any other supervised PDU-session procedure.
	// TS 24.501 §6.3.1.2.3 b) explicitly requires secondary
	// authentication to be aborted when UE-requested release arrives;
	// §6.3.2.5 c) gives release priority over modification.
	switch smCtx.PendingProc {
	case pendingSecondaryAuth:
		h.cancelN1Timer(rbCtx, ref, TimerT3590)
		smCtx.SecAuthSessionID = ""
	case pendingModify:
		h.cancelN1Timer(rbCtx, ref, TimerT3591)
	}

	// TS 23.502 §4.3.4.2 steps 2/3a release the SM policy and UP
	// resources before the Release Command leg. This helper also releases
	// charging, UE IP, NSAC admission, and any local-PSA PFCP sessions.
	h.releaseSessionResourcesWithContext(rbCtx, smCtx)

	// Persist-before-send: a peer SMF can retransmit the exact codec
	// payload after failover. PendingProc=RELEASE also proves that the
	// resource teardown above already ran, so Complete, T3592 exhaustion,
	// and ReleaseSmContext delete only this residual record.
	smCtx.PendingProc = pendingRelease
	smCtx.PendingN1 = cmd
	smCtx.PendingN2 = nil
	smCtx.PendingModQFIs = nil
	smCtx.N1Retransmits = 0
	smCtx.UpCnxState = "RELEASING"
	if err := h.persist(rbCtx, smCtx); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"persist releasing SM context: "+err.Error())
		return
	}

	if err := h.transferPendingN1N2(rbCtx, smCtx); err != nil {
		// T3592 retransmits the already-persisted exact command.
		h.logger.Warn("smf: N1N2 transfer of UE-requested RELEASE COMMAND failed (T3592 will retransmit)",
			"ref", ref, "err", err)
	}
	if err := h.armN1Timer(rbCtx, ref, pendingRelease); err != nil {
		h.logger.Error("smf: arm T3592 (UE-requested release)", "ref", ref, "err", err)
	}

	h.logger.Info("smf: UE-requested release accepted — RELEASE COMMAND sent, T3592 running",
		"ref", ref, "pti", req.PTI)
	h.writeUpdated(w, nil)
}

// handleReleaseComplete closes only the RELEASE procedure whose exact
// persisted command the UE answers. TS 24.501 §6.3.3.3 requires the SMF
// to stop T3592 and consider the session released upon that Complete.
// PSI/PTI correlation prevents an unsolicited or stale Complete from
// deleting an active/different transaction's SM context.
func (h *Handlers) handleReleaseComplete(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext, raw []byte) {
	if smCtx.PendingProc != pendingRelease || len(smCtx.PendingN1) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"no PDU session release procedure in progress")
		return
	}

	decoded, err := nas.DecodeNASMessage(raw)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"PDU SESSION RELEASE COMPLETE decode: "+err.Error())
		return
	}
	complete, ok := decoded.(*nas.PDUSessionReleaseComplete)
	if !ok {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"n1SmMsg is not a PDU SESSION RELEASE COMPLETE")
		return
	}

	pending, err := nas.DecodeNASMessage(smCtx.PendingN1)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"decode persisted PDU SESSION RELEASE COMMAND: "+err.Error())
		return
	}
	command, ok := pending.(*nas.PDUSessionReleaseCommand)
	if !ok {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"persisted RELEASE procedure does not contain a PDU SESSION RELEASE COMMAND")
		return
	}
	if complete.PDUSessionID != command.PDUSessionID || complete.PTI != command.PTI ||
		int(complete.PDUSessionID) != smCtx.PDUSessionID {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			fmt.Sprintf("RELEASE COMPLETE PSI/PTI %d/%d does not match pending command %d/%d",
				complete.PDUSessionID, complete.PTI, command.PDUSessionID, command.PTI))
		return
	}

	h.cancelN1Timer(ctx, ref, TimerT3592)
	if err := h.deleteSMContext(ctx, ref); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete sm context: "+err.Error())
		return
	}
	h.logger.Info("smf: PDU SESSION RELEASE COMPLETE — T3592 stopped, session released", "ref", ref)
	h.writeUpdated(w, nil)
}
