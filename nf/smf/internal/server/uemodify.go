// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// UE-requested PDU session modification (TS 24.501 §6.4.2, TS 23.502
// §4.3.3.2). The UE sends a PDU SESSION MODIFICATION REQUEST (NAS
// message type 201) inside a UL NAS Transport; the AMF relays it
// transparently to Update SM Context (n1SmMsg, uemodify → handleUplinkN1).
// The SMF evaluates the request and either:
//
//   - accepts it (§6.4.2.3: "the SMF shall perform the network-requested
//     PDU session modification procedure as specified in clause 6.3.2")
//     — it re-authorizes the session's currently-provisioned policy and
//     sends the PDU SESSION MODIFICATION COMMAND under T3591, reusing the
//     exact machinery the PCF-driven (network-requested) path uses. The
//     COMMAND carries the PTI the UE allocated (§6.3.2.2: "If the
//     network-requested PDU session modification procedure is triggered
//     by a UE-requested PDU session modification procedure, the SMF shall
//     set the PTI IE ... to the PTI of the PDU SESSION MODIFICATION
//     REQUEST message"); or
//
//   - declines it (§6.4.2.4.1) — it sends a PDU SESSION MODIFICATION
//     REJECT with the appropriate 5GSM cause.
//
// HONEST SCOPE (the narrowing). This core authorizes the session's
// existing operator/PCC policy back to the UE; it does NOT perform QoS
// negotiation on the UE's behalf:
//
//   - A request that carries NO Requested QoS rules / Requested QoS flow
//     descriptions (e.g. a capability/parameter-only modification, an
//     always-on request, a re-sync request) is ACCEPTED: the SMF commands
//     the currently-authorized Session-AMBR + QoS flows under the UE's
//     PTI. This is the REQUEST→COMMAND→COMPLETE happy path.
//   - A request that asks to modify or delete QoS rules / flow
//     descriptions (packet filters) is REJECTED with 5GSM cause #44
//     "semantic errors in packet filter(s)": every dedicated flow in this
//     core is created by operator/PCC policy, never by the UE, and
//     §6.4.2.4.1 mandates #44 when the UE targets packet filter(s) it did
//     not create. The SMF does not admit UE-created flows, GBR
//     admission, or 5QI arbitration — that deeper negotiation is out of
//     scope and is honestly rejected rather than faked.
//   - A malformed request (undecodable 5GSM) is REJECTED with #31
//     "request rejected, unspecified".
//   - A request that arrives while a network-requested MODIFICATION
//     COMMAND is still outstanding (PendingProc == MODIFY) collides:
//     per §6.3.2.5 d) ii) the network IGNORES the request and proceeds
//     with the network-requested procedure (no COMMAND, no REJECT).
package server

import (
	"context"
	"net/http"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
)

// handleModificationRequest processes a UE-requested PDU SESSION
// MODIFICATION REQUEST (TS 24.501 §6.4.2) relayed by the AMF as the
// n1SmMsg of Update SM Context. raw is the full 5GSM message
// (EPD, PDU session ID, PTI, message type, IEs).
func (h *Handlers) handleModificationRequest(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext, raw []byte) {
	pti := raw[2] // TS 24.501 §9.1.1: octet 3 is the PTI.

	// Collision (TS 24.501 §6.3.2.5 d) ii): a UE MODIFICATION REQUEST
	// arriving while the network's own MODIFICATION COMMAND is still
	// outstanding for this PDU session is ignored, and the SMF proceeds
	// with the network-requested procedure. (The request carries no
	// URSP rule enforcement reports in this core, so item i) does not
	// apply.) Answer 200 with no N1 so the outstanding T3591 keeps
	// driving the network-requested command.
	if smCtx.PendingProc == pendingModify {
		h.logger.Info("smf: UE MODIFICATION REQUEST collided with outstanding network command — ignored (TS 24.501 §6.3.2.5 d)",
			"ref", ref, "pti", pti)
		h.writeUpdated(w, nil)
		return
	}

	// Decode the 5GSM body (after EPD/PSI/PTI/message-type) so the
	// requested QoS IEs can be inspected. A decode failure is a
	// malformed request → REJECT #31.
	var req nas.PDUSessionModificationRequest
	if err := req.Decode(raw[4:]); err != nil {
		h.logger.Warn("smf: PDU SESSION MODIFICATION REQUEST decode failed — REJECT #31",
			"ref", ref, "pti", pti, "err", err)
		h.sendModificationReject(ctx, w, ref, smCtx, pti, gsmCauseRequestRejectedUnspecified)
		return
	}

	// The UE requested specific QoS handling — a modification or
	// deletion of QoS rules / flow descriptions (packet filters). In
	// this core every dedicated QoS flow is bound from operator/PCC
	// policy (qosflow.go), never created on a UE request, so the UE is
	// necessarily targeting packet filter(s) it did not create.
	// TS 24.501 §6.4.2.4.1 mandates 5GSM cause #44 "semantic errors in
	// packet filter(s)" for exactly this case.
	if req.RequestedQoSRules != nil || req.RequestedQoSFlowDescriptions != nil {
		h.logger.Info("smf: UE MODIFICATION REQUEST targets QoS rules/flows not UE-created — REJECT #44 (TS 24.501 §6.4.2.4.1)",
			"ref", ref, "pti", pti)
		h.sendModificationReject(ctx, w, ref, smCtx, pti, gsmCauseSemanticErrorInPacketFilters)
		return
	}

	// Accepted (TS 24.501 §6.4.2.3): perform the network-requested
	// modification procedure. Re-authorize the session's
	// currently-provisioned QoS (the Session-AMBR the PCF last
	// authorized) and command it back under the UE's PTI, reusing the
	// T3591 machinery. No flow diff — the request carried no QoS-rule
	// changes — so the COMMAND is the AMBR-only shape, byte-identical to
	// the network-requested AMBR-only command except for the PTI.
	if err := h.commandUEModification(ctx, ref, smCtx, pti); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	h.writeUpdated(w, nil)
}

// commandUEModification builds and sends the PDU SESSION MODIFICATION
// COMMAND accepting a UE-requested modification (TS 24.501 §6.4.2.3 →
// §6.3.2.2), persisting the pending state before the N1N2 transfer and
// arming T3591. pti is the UE-allocated PTI echoed into the command
// (§6.3.2.2). Persist-before-I/O: PendingProc/PendingN1 are stored
// first so a T3591 fire on any replica retransmits the exact command.
func (h *Handlers) commandUEModification(ctx context.Context, ref string, smCtx *SMContext, pti uint8) error {
	// Re-authorize: the authorized Session-AMBR is what the session
	// currently carries (last PCF decision folded in by
	// SmPolicyUpdateNotify). No QoS-rule delta — the accepted UE
	// request did not carry rule/flow changes — so nil rule/desc keeps
	// the command in the AMBR-only shape.
	n1Cmd, err := buildModificationCommand(uint8(smCtx.PDUSessionID), pti,
		smCtx.AmbrUplink, smCtx.AmbrDownlink, nil, nil)
	if err != nil {
		return err
	}

	smCtx.PendingProc = pendingModify
	smCtx.PendingN1 = n1Cmd
	smCtx.PendingN2 = nil
	smCtx.PendingModQFIs = nil
	smCtx.N1Retransmits = 0
	if err := h.persist(ctx, smCtx); err != nil {
		return err
	}

	if err := h.transferPendingN1N2(ctx, smCtx); err != nil {
		// A lost first send is recovered by T3591 retransmission —
		// same posture as the network-requested path.
		h.logger.Warn("smf: N1N2 transfer of UE-requested MODIFICATION COMMAND failed (T3591 will retransmit)",
			"ref", ref, "err", err)
	}
	if err := h.armN1Timer(ctx, ref, pendingModify); err != nil {
		h.logger.Error("smf: arm T3591 (UE-requested)", "ref", ref, "err", err)
	}
	h.logger.Info("smf: UE-requested modification accepted — MODIFICATION COMMAND sent, T3591 running (TS 24.501 §6.4.2.3)",
		"ref", ref, "pti", pti, "ambrUl", smCtx.AmbrUplink, "ambrDl", smCtx.AmbrDownlink)
	return nil
}

// sendModificationReject answers a declined UE-requested modification
// with a PDU SESSION MODIFICATION REJECT (TS 24.501 §6.4.2.4.1)
// carrying the given 5GSM cause and the UE's PTI. No T3591 is armed —
// the reject ends the procedure. The reject rides the same
// Namf_Communication N1N2 transfer as any downlink NAS; the session
// state is untouched.
func (h *Handlers) sendModificationReject(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext, pti, cause uint8) {
	n1, err := buildModificationReject(uint8(smCtx.PDUSessionID), pti, cause)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "build modification reject: "+err.Error())
		return
	}
	if err := h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID, n1, nil, "", smCtx.SNSSAI); err != nil {
		// Best-effort: the UE-requested procedure has no network-side
		// supervision timer, so a lost reject is not retransmitted —
		// the UE's own T3581 expiry drives its abnormal handling.
		h.logger.Warn("smf: N1N2 transfer of MODIFICATION REJECT failed", "ref", ref, "err", err)
	}
	h.logger.Info("smf: UE-requested modification declined — MODIFICATION REJECT sent (TS 24.501 §6.4.2.4.1)",
		"ref", ref, "pti", pti, "cause", cause)
	h.writeUpdated(w, nil)
}
