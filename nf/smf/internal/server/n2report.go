// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// n2report.go — the reverse leg of AF-initiated QoS: after the gNB
// answers a PDU Session Resource Modify (n2modify.go), the SMF reports
// the per-PCC-rule enforcement outcome back to the PCF
// (Npcf_SMPolicyControl_Update, TS 29.512 §4.2.4) so the PCF can notify
// the AF (Npcf_PolicyAuthorization_Notify) and an IMS P-CSCF / MCX
// server can gate SIP preconditions on the bearer being ready.
//
//   - A QoS flow the gNB admitted → ruleStatus ACTIVE (§4.2.4.7,
//     successful resources allocation).
//   - A QoS flow the gNB refused / the SMF rolled back → ruleStatus
//     INACTIVE + failureCode RES_ALLO_FAIL (§4.2.4.16, failed resources
//     allocation).
//
// Correlation: the persisted QoSFlow binds a PCC rule id to a QFI
// (SMContext.Flows — QoSFlow.PCCRuleID ↔ QoSFlow.QFI), so the gNB's
// per-QFI accept/fail lists map straight back to rule ids. Only rules
// the PCF provisioned from an AF app session are reported (the "af-"
// rule-id scheme, pccrules.go) — static / UE-requested rules are the
// SMF's own and carry no AF owner to notify.
//
// Best-effort by design: the report is gated by
// Config.ReportPccRuleOutcome (off ⇒ the N2 folding is byte-identical
// to legacy), and a PCF that does not answer only logs — it never
// breaks the session. Nothing new is persisted, so the recovery sweep
// needs no change.
package server

import (
	"context"

	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
)

// afRuleIDPrefix marks a PCC rule the PCF derived from an AF app
// session (nf/pcf/internal/server/pccrules.go: "af-{appSessionId}-
// {medCompN}-{fNum}"). Only these rules have an AF owner the reverse
// notification path can reach.
const afRuleIDPrefix = "af-"

// reportRuleOutcome POSTs an Npcf_SMPolicyControl_Update carrying
// ruleReports for the AF-owned QoS flows the gNB just accepted /
// refused (TS 29.512 §4.2.4). active are the QFIs the gNB admitted
// (ruleStatus ACTIVE); inactive the QFIs it refused or the SMF rolled
// back (ruleStatus INACTIVE + failureCode). flows is the rule↔QFI
// binding the report is resolved against (the flows as they stood
// BEFORE any rollback removed them — pass smCtx.Flows captured up
// front). No-op when reporting is disabled or nothing AF-owned matched.
func (h *Handlers) reportRuleOutcome(ctx context.Context, ref string, smCtx *SMContext, flows []QoSFlow, active, inactive []uint8, failure npcf.FailureCode) {
	if !h.cfg.ReportPccRuleOutcome || smCtx.SMPolicyID == "" {
		return
	}

	byQFI := map[uint8]string{}
	for _, f := range flows {
		if isAFRule(f.PCCRuleID) {
			byQFI[f.QFI] = f.PCCRuleID
		}
	}

	activeIDs := ruleIDsFor(byQFI, active)
	inactiveIDs := ruleIDsFor(byQFI, inactive)
	if len(activeIDs) == 0 && len(inactiveIDs) == 0 {
		return // nothing AF-owned to report — legacy behaviour preserved
	}

	var reports []npcf.RuleReport
	if len(activeIDs) > 0 {
		reports = append(reports, npcf.RuleReport{
			PccRuleIds: activeIDs,
			RuleStatus: npcf.ACTIVE,
		})
	}
	if len(inactiveIDs) > 0 {
		rr := npcf.RuleReport{
			PccRuleIds: inactiveIDs,
			RuleStatus: npcf.INACTIVE,
		}
		if failure != "" {
			fc := failure
			rr.FailureCode = &fc
		}
		reports = append(reports, rr)
	}

	upd := npcf.SmPolicyUpdateContextData{RuleReports: &reports}
	if err := h.pcf.UpdateSMPolicy(ctx, smCtx.SMPolicyID, upd); err != nil {
		// Best-effort: a PCF that does not answer must not break the
		// session (TS 29.512 §4.2.4 report is informational to the PCF).
		h.logger.Warn("smf: PCC-rule outcome report to PCF failed — session unaffected",
			"ref", ref, "smPolicyId", smCtx.SMPolicyID, "err", err)
		return
	}
	h.logger.Info("smf: reported PCC-rule outcome to PCF (TS 29.512 §4.2.4)",
		"ref", ref, "smPolicyId", smCtx.SMPolicyID,
		"active", activeIDs, "inactive", inactiveIDs)
}

// isAFRule reports whether a PCC rule id was provisioned by the PCF
// from an AF app session (has an AF owner reachable on the reverse path).
func isAFRule(pccRuleID string) bool {
	return len(pccRuleID) >= len(afRuleIDPrefix) && pccRuleID[:len(afRuleIDPrefix)] == afRuleIDPrefix
}

// ruleIDsFor resolves a QFI list to the AF rule ids bound to those QFIs
// (dropping QFIs with no AF-owned binding), deterministic in QFI order.
func ruleIDsFor(byQFI map[uint8]string, qfis []uint8) []string {
	var out []string
	seen := map[string]bool{}
	for _, q := range qfis {
		if id, ok := byQFI[q]; ok && !seen[id] {
			out = append(out, id)
			seen[id] = true
		}
	}
	return out
}
