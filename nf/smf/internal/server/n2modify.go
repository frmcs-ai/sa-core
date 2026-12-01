// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// n2modify.go — the SMF side of the NGAP PDU Session Resource Modify
// answer (TS 38.413 §8.2.3). The AMF transfers the gNB's per-session
// outcome transparently to the SMF (TS 38.413 §8.2.3.2: "the AMF
// shall ... transfer transparently the PDU Session Resource Modify
// Response Transfer IE or PDU Session Resource Modify Unsuccessful
// Transfer IE to each SMF") via Update SM Context:
//
//   - n2SmInfoType=PDU_RES_MOD_RSP → §9.3.4.4 Response Transfer.
//     Accepted QFIs are confirmed; QFIs in the QoS Flow Failed to Add
//     or Modify List are rolled back — §8.2.3.2 has the NG-RAN "fall
//     back to the configuration of the ... QoS flow as it was
//     configured prior to the reception of the PDU SESSION RESOURCE
//     MODIFY REQUEST message", so a failed flow has no radio leg: the
//     SMF releases its N4 PDR/QER pair, drops it from the persisted
//     flow map and deletes the NAS QoS rule at the UE (the gNB passed
//     the NAS-PDU if at least one request succeeded).
//   - n2SmInfoType=PDU_RES_MOD_FAIL → §9.3.4.17 Unsuccessful
//     Transfer. The whole per-session transfer was rejected AND the
//     NAS-PDU was NOT passed to the UE (§8.2.3.2: the NG-RAN passes
//     it "only if at least one of the requests ... is successful"),
//     so the SMF rolls back every pending flow add and aborts the
//     network-requested procedure (stop T3591, drop the pending
//     command) — no NAS cleanup is owed to a UE that never saw the
//     command.
//
// Correlation state (SMContext.PendingModQFIs / PendingN2) lives in
// the UDSF record, so whichever replica receives the Modify Response
// folds it against the same pending set. A response that matches no
// pending QFIs (stale, duplicated, or already superseded) is a no-op.
package server

import (
	"context"
	"net/http"

	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
)

// pendingScoped filters a QFI list to those that were asked about (in
// the pending set) — a QFI outside the pending set is a stale / foreign
// answer and carries no reportable outcome.
func pendingScoped(qfis []uint8, pending map[uint8]bool) []uint8 {
	var out []uint8
	for _, q := range qfis {
		if pending[q] {
			out = append(out, q)
		}
	}
	return out
}

// N2SmInfoType values of the PDU Session Resource Modify answer
// (TS 29.502 Table 6.1.6.3.12-1: "PDU_RES_MOD_RSP" = PDU Session
// Resource Modify Response Transfer, "PDU_RES_MOD_FAIL" = PDU Session
// Resource Modify Unsuccessful Transfer). Declared locally because
// the generated enum subset in codecs/gen/sbi/nsmf_pdusession covers
// only the values previously used; the type is an open string enum.
const (
	n2SmInfoTypePDUResModRsp  gen.N2SmInfoType = "PDU_RES_MOD_RSP"
	n2SmInfoTypePDUResModFail gen.N2SmInfoType = "PDU_RES_MOD_FAIL"
)

// handleN2ModifyResponse folds a §9.3.4.4 Modify Response Transfer
// into the persisted flow state (see the package comment above for
// the spec grounding).
func (h *Handlers) handleN2ModifyResponse(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext, raw []byte) {
	accepted, failed, err := parseModifyResponseTransfer(raw)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}

	// Capture the rule↔QFI binding before any rollback mutates Flows —
	// the reverse PCC-rule outcome report (n2report.go) resolves the
	// gNB's accepted/failed QFIs against it.
	flowsAtReport := append([]QoSFlow(nil), smCtx.Flows...)

	pending := map[uint8]bool{}
	for _, q := range smCtx.PendingModQFIs {
		pending[q] = true
	}

	// Roll back the failed flows we actually asked the gNB about —
	// a failed QFI outside the pending set is a stale/foreign answer
	// and must not tear down an innocent flow.
	var rollback []QoSFlow
	var kept []QoSFlow
	for _, f := range smCtx.Flows {
		fail := false
		for _, q := range failed {
			if f.QFI == q && pending[q] {
				fail = true
				break
			}
		}
		if fail {
			rollback = append(rollback, f)
		} else {
			kept = append(kept, f)
		}
	}

	if len(rollback) > 0 {
		// N4: remove the failed flows' PDR/QER pairs (TS 29.244
		// §7.5.4.6 Remove PDR / §7.5.4.9 Remove QER). Best-effort like
		// the create leg — the persisted flow map is authoritative.
		rel := make([]n4.QoSFlowParams, 0, len(rollback))
		for _, f := range rollback {
			rel = append(rel, n4FlowParams(f))
		}
		if err := h.n4cFor(smCtx.UpfID).ReleaseQoSFlows(ctx, smCtx.UPSEID, rel); err != nil {
			h.logger.Warn("smf: N4 rollback of gNB-failed QoS flows failed", "ref", ref, "err", err)
		}
		smCtx.Flows = kept

		// NAS: the gNB passed the original command to the UE (at least
		// one request succeeded, else the session would sit in the
		// failed-to-modify list), so the UE holds QoS rules whose radio
		// leg does not exist. Delete them with a fresh network-requested
		// PDU SESSION MODIFICATION COMMAND (TS 24.501 §6.3.2.2, PTI 0)
		// that REPLACES the pending command under T3591 — the
		// supervision machinery keys on the latest persisted PendingN1,
		// and either COMPLETE closes the procedure.
		qosRules, qosFlowDescs, err := nasQoSRuleOps(nil, rollback)
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode QoS rule rollback: "+err.Error())
			return
		}
		n1Cmd, err := buildModificationCommand(uint8(smCtx.PDUSessionID), 0,
			smCtx.AmbrUplink, smCtx.AmbrDownlink, qosRules, qosFlowDescs)
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "build rollback command: "+err.Error())
			return
		}
		smCtx.PendingProc = pendingModify
		smCtx.PendingN1 = n1Cmd
		smCtx.N1Retransmits = 0
		// The gNB already refused these flows — the rollback is
		// NAS-only, no N2 rides along.
		smCtx.PendingN2, smCtx.PendingModQFIs = nil, nil
		if err := h.persist(ctx, smCtx); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
			return
		}
		if err := h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID, n1Cmd, nil, "", smCtx.SNSSAI); err != nil {
			h.logger.Warn("smf: N1N2 transfer of rollback command failed (T3591 will retransmit)",
				"ref", ref, "err", err)
		}
		if err := h.armN1Timer(ctx, ref, pendingModify); err != nil {
			h.logger.Error("smf: arm T3591 (rollback)", "ref", ref, "err", err)
		}
		h.logger.Warn("smf: gNB failed QoS flows — rolled back N4 + NAS delete sent (TS 38.413 §8.2.3.2)",
			"ref", ref, "failedQfis", failed, "acceptedQfis", accepted)
		// Reverse path: report the outcome per PCC rule to the PCF —
		// accepted flows ACTIVE, the rolled-back ones INACTIVE
		// (RES_ALLO_FAIL). Scoped to the QFIs we asked about (pending).
		h.reportRuleOutcome(ctx, ref, smCtx, flowsAtReport,
			pendingScoped(accepted, pending), pendingScoped(failed, pending),
			npcf.RESALLOFAIL)
		h.writeUpdated(w, nil)
		return
	}

	// All-accepted (or release-only / stale) answer: the RAN leg of
	// the modification is closed — drop the pending N2 so a T3591
	// retransmission re-sends the NAS command alone.
	if len(smCtx.PendingModQFIs) > 0 || len(smCtx.PendingN2) > 0 {
		smCtx.PendingN2, smCtx.PendingModQFIs = nil, nil
		if err := h.persist(ctx, smCtx); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
			return
		}
	}
	h.logger.Info("smf: N2 modify response folded — flows confirmed by gNB",
		"ref", ref, "acceptedQfis", accepted)
	// Reverse path: the gNB admitted every asked-about flow — report the
	// AF-owned ones ACTIVE to the PCF (TS 29.512 §4.2.4.7).
	h.reportRuleOutcome(ctx, ref, smCtx, flowsAtReport,
		pendingScoped(accepted, pending), nil, "")
	h.writeUpdated(w, nil)
}

// handleN2ModifyFailure folds a §9.3.4.17 Modify Unsuccessful
// Transfer: the gNB rejected the whole per-session transfer and fell
// back to its prior configuration (TS 38.413 §8.2.3.2), and it did
// NOT pass the NAS-PDU to the UE — so the SMF rolls back the pending
// flow adds and aborts the supervised procedure.
func (h *Handlers) handleN2ModifyFailure(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext, raw []byte) {
	cause, err := parseModifyUnsuccessfulTransfer(raw)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}

	// Capture the rule↔QFI binding and the asked-about QFIs before the
	// rollback mutates Flows / clears PendingModQFIs — the whole per-
	// session transfer was rejected, so every pending QFI is reported
	// INACTIVE to the PCF (n2report.go).
	flowsAtReport := append([]QoSFlow(nil), smCtx.Flows...)
	askedQFIs := append([]uint8(nil), smCtx.PendingModQFIs...)

	pending := map[uint8]bool{}
	for _, q := range smCtx.PendingModQFIs {
		pending[q] = true
	}
	var rollback []QoSFlow
	var kept []QoSFlow
	for _, f := range smCtx.Flows {
		if pending[f.QFI] {
			rollback = append(rollback, f)
		} else {
			kept = append(kept, f)
		}
	}
	if len(rollback) > 0 {
		rel := make([]n4.QoSFlowParams, 0, len(rollback))
		for _, f := range rollback {
			rel = append(rel, n4FlowParams(f))
		}
		if err := h.n4cFor(smCtx.UpfID).ReleaseQoSFlows(ctx, smCtx.UPSEID, rel); err != nil {
			h.logger.Warn("smf: N4 rollback after modify failure failed", "ref", ref, "err", err)
		}
		smCtx.Flows = kept
	}

	// Abort the network-requested procedure: the UE never received the
	// command, so there is nothing to supervise or clean up NAS-side.
	if smCtx.PendingProc == pendingModify {
		h.cancelN1Timer(ctx, ref, TimerT3591)
		smCtx.PendingProc, smCtx.PendingN1, smCtx.N1Retransmits = "", nil, 0
	}
	smCtx.PendingN2, smCtx.PendingModQFIs = nil, nil
	if err := h.persist(ctx, smCtx); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
		return
	}
	h.logger.Warn("smf: PDU session resource modify rejected by gNB — procedure aborted, flow adds rolled back",
		"ref", ref, "cause", cause, "rolledBack", len(rollback))
	// Reverse path: the whole per-session transfer failed — every asked-
	// about flow is INACTIVE + RES_ALLO_FAIL to the PCF (TS 29.512
	// §4.2.4.16).
	h.reportRuleOutcome(ctx, ref, smCtx, flowsAtReport,
		nil, askedQFIs, npcf.RESALLOFAIL)
	h.writeUpdated(w, nil)
}
