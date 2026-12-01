// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file closes the PCF→SMF dynamic-policy loop:
// Npcf_SMPolicyControl_UpdateNotify (TS 29.512 §4.2.3). An AF
// app-session event on Npcf_PolicyAuthorization is session-bound to an
// existing SM Policy Association (TS 29.513 §6.2 — match on UE
// identity, and DNN / S-NSSAI when provided), the PCF re-derives the
// SmPolicyDecision from its policy sources (configured YAML + UDR SM
// policy data), and a changed decision is POSTed to the SMF's
// "{notificationUri}/update" (TS 29.512 §4.2.3.2) — where the SMF
// turns it into a PDU SESSION MODIFICATION COMMAND under T3591.
//
// Session binding needs a lookup the UDSF's key-value surface does not
// give us for free: associations are keyed by (SUPI, PDU session id),
// but the AF identifies the flow by SUPI (+ DNN / S-NSSAI). The PCF
// therefore maintains a binding index record per SUPI
// (storage=sm-policy-bindings, DNN → smPolicyId) written at Create and
// pruned at Delete. AF media components ARE folded into the decision:
// re-derivation projects the bound app sessions' MediaSubComponent
// flow descriptions into dynamic PCC rules + QoS decisions
// (pccrules.go, TS 29.512 §5.6.2.6/§5.6.2.8), and the AF event is the
// re-evaluation trigger (TS 29.512 §4.2.3.2: the PCF provisions
// policies "in response to information provided to the PCF via the Rx
// or N5 reference points").
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	pcfclient "github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/policy"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF storage bucket for the SUPI → SM-policy binding index
// (realm=pcf). One record per SUPI; body is smPolicyBinding.
const storageBindings = "sm-policy-bindings"

// smPolicyBinding indexes a SUPI's SM Policy Associations by DNN so an
// AF app-session (which carries SUPI + optional DNN / S-NSSAI, not the
// PDU session id) can be bound to one association (TS 29.513 §6.2).
type smPolicyBinding struct {
	// Sessions maps DNN → smPolicyId ("{supi}-{psi}").
	Sessions map[string]string `json:"sessions"`
}

// SMFNotifyClient is the Npcf_SMPolicyControl_UpdateNotify surface
// (internal/client.SMFNotifier). Optional — set via WithSMFNotify; nil
// ⇒ re-evaluated decisions are persisted but not pushed to the SMF.
type SMFNotifyClient interface {
	UpdateNotify(ctx context.Context, notificationUri, resourceUri string, decision gen.SmPolicyDecision) error
}

// WithSMFNotify enables UpdateNotify delivery to the SMF's registered
// notificationUri. Returns the receiver for chaining.
func (h *Handlers) WithSMFNotify(smf SMFNotifyClient) *Handlers {
	h.smf = smf
	return h
}

// policySnssai maps a wire S-NSSAI to the policy engine's type.
func policySnssai(sl *common.Snssai) *policy.Snssai {
	if sl == nil {
		return nil
	}
	sn := &policy.Snssai{SST: sl.Sst}
	if sl.Sd != nil {
		sn.SD = *sl.Sd
	}
	return sn
}

// deriveDecision computes the SmPolicyDecision for an SM policy
// context: the configured YAML rule (first-match on DNN + S-NSSAI)
// overlaid with the operator SM policy data read live from the UDR
// (TS 29.519 §5.2.3.3.1), plus the dynamic PCC rules (TS 29.512
// §5.6.2.6) from the static YAML rules and the bound AF app sessions
// (pccrules.go). Shared by Create and by the AF-triggered
// re-evaluation so both paths derive identically.
func (h *Handlers) deriveDecision(ctx context.Context, ctxData *gen.SmPolicyContextData) gen.SmPolicyDecision {
	sn := policySnssai(ctxData.SliceInfo)
	rule := h.policy.Decide(ctxData.Dnn, sn)
	decision := decisionFromRule(rule)

	// Dynamic PCC rules + QoS decisions (TS 29.512 §5.6.2.4 "pccRules"
	// / "qosDecs"): operator statics first, then the AF-derived rules.
	var rs ruleSet
	staticPccRules(&rs, rule)
	h.afPccRules(ctx, &rs, ctxData)
	rs.applyTo(&decision)

	if h.udr != nil {
		if data, err := h.udr.GetSmPolicyData(ctx, string(ctxData.Supi)); err == nil {
			sst, sd := 0, ""
			if sn != nil {
				sst, sd = sn.SST, sn.SD
			}
			dp := pcfclient.DnnPolicyFor(data, sst, sd, ctxData.Dnn)
			if dp.HasOverride {
				applyUDROverride(&decision, dp)
				h.logger.Info("pcf: applied UDR SM policy override",
					"supi", string(ctxData.Supi), "dnn", ctxData.Dnn,
					"online", dp.Online, "offline", dp.Offline)
			}
		} else if !errors.Is(err, pcfclient.ErrNoPolicyData) {
			h.logger.Warn("pcf: UDR sm-policy-data fetch failed; using configured policy",
				"supi", string(ctxData.Supi), "err", err)
		}
	}
	return decision
}

// putBinding upserts the SUPI's binding index entry (DNN →
// smPolicyId). Best-effort: a failed index write degrades AF-triggered
// re-evaluation for this session, never the association itself.
func (h *Handlers) putBinding(ctx context.Context, supi, dnn, smPolicyId string) {
	b := smPolicyBinding{Sessions: map[string]string{}}
	if rec, err := h.st.GetRecord(ctx, realm, storageBindings, supi); err == nil {
		if err := json.Unmarshal(rec.Body, &b); err != nil || b.Sessions == nil {
			b.Sessions = map[string]string{}
		}
	} else if !errors.Is(err, state.ErrNotFound) {
		h.logger.Warn("pcf: read sm-policy binding index", "supi", supi, "err", err)
	}
	b.Sessions[dnn] = smPolicyId
	raw, err := json.Marshal(b)
	if err != nil {
		h.logger.Warn("pcf: encode sm-policy binding index", "supi", supi, "err", err)
		return
	}
	if err := h.st.PutRecord(ctx, realm, storageBindings, supi, state.Record{
		Body: raw, ContentType: "application/json",
	}); err != nil {
		h.logger.Warn("pcf: persist sm-policy binding index", "supi", supi, "err", err)
	}
}

// dropBinding removes the DNN entry from the SUPI's binding index (if
// it still points at smPolicyId) and deletes the record when empty.
func (h *Handlers) dropBinding(ctx context.Context, supi, dnn, smPolicyId string) {
	rec, err := h.st.GetRecord(ctx, realm, storageBindings, supi)
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("pcf: read sm-policy binding index", "supi", supi, "err", err)
		}
		return
	}
	var b smPolicyBinding
	if err := json.Unmarshal(rec.Body, &b); err != nil || b.Sessions[dnn] != smPolicyId {
		return
	}
	delete(b.Sessions, dnn)
	if len(b.Sessions) == 0 {
		if err := h.st.DeleteRecord(ctx, realm, storageBindings, supi); err != nil && !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("pcf: delete sm-policy binding index", "supi", supi, "err", err)
		}
		return
	}
	raw, err := json.Marshal(b)
	if err != nil {
		h.logger.Warn("pcf: encode sm-policy binding index", "supi", supi, "err", err)
		return
	}
	if err := h.st.PutRecord(ctx, realm, storageBindings, supi, state.Record{
		Body: raw, ContentType: "application/json",
	}); err != nil {
		h.logger.Warn("pcf: persist sm-policy binding index", "supi", supi, "err", err)
	}
}

// afBinding is the session-binding input an AF app-session actually
// carries (TS 29.514 AppSessionContextReqData): the UE identity plus
// optional DNN / S-NSSAI.
type afBinding struct {
	Supi      string
	Dnn       *string
	SliceInfo *common.Snssai
}

// triggerReevaluation is the Npcf_PolicyAuthorization hook: an AF
// app-session create/update/delete is N5 information that may change
// the bound PDU session's policies (TS 29.512 §4.2.3.2), so the PCF
// re-evaluates the bound SM Policy Association. Synchronous but
// best-effort — it never fails the AF-facing request.
func (h *Handlers) triggerReevaluation(r *http.Request, req *pa.AppSessionContextReqData) {
	if req == nil || req.Supi == nil || *req.Supi == "" {
		h.logger.Debug("pcf: app-session carries no SUPI — session binding not possible (TS 29.513 §6.2)")
		return
	}
	h.reevaluateBoundPolicy(r.Context(), afBinding{
		Supi:      string(*req.Supi),
		Dnn:       req.Dnn,
		SliceInfo: req.SliceInfo,
	}, apiRoot(r))
}

// reevaluateBoundPolicy is the TS 29.513 policy loop: session-bind the
// AF request to one SM Policy Association (§6.2 — all provided
// parameters must match), re-derive the SmPolicyDecision, and — only
// if it changed — send UpdateNotify to the SMF (TS 29.512 §4.2.3.2)
// and record the delivered decision. Best-effort by design: every
// failure leg logs and returns with the association untouched; the
// SMF-side procedure is idempotent and a lost notify is retried on the
// next trigger.
func (h *Handlers) reevaluateBoundPolicy(ctx context.Context, bind afBinding, root string) {
	if bind.Supi == "" {
		return // no UE identity — session binding impossible (TS 29.513 §6.2 b)
	}

	rec, err := h.st.GetRecord(ctx, realm, storageBindings, bind.Supi)
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("pcf: read sm-policy binding index", "supi", bind.Supi, "err", err)
		}
		return // no SM Policy Association bound to this UE
	}
	var b smPolicyBinding
	if err := json.Unmarshal(rec.Body, &b); err != nil {
		h.logger.Warn("pcf: decode sm-policy binding index", "supi", bind.Supi, "err", err)
		return
	}

	var smPolicyId string
	switch {
	case bind.Dnn != nil:
		smPolicyId = b.Sessions[*bind.Dnn] // DNN must match if provided (§6.2 c)
	case len(b.Sessions) == 1:
		for _, v := range b.Sessions {
			smPolicyId = v
		}
	default:
		h.logger.Info("pcf: session binding ambiguous — AF gave no DNN and the UE has several PDU sessions",
			"supi", bind.Supi, "sessions", len(b.Sessions))
		return
	}
	if smPolicyId == "" {
		return
	}
	h.reevaluateAssociation(ctx, bind, smPolicyId, root)
}

// reevaluateAssociation loads the association, checks the remaining
// binding parameters, re-derives and (on change) notifies.
func (h *Handlers) reevaluateAssociation(ctx context.Context, bind afBinding, smPolicyId, root string) {
	rec, err := h.st.GetRecord(ctx, realm, storage, smPolicyId)
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("pcf: read association for re-evaluation", "smPolicyId", smPolicyId, "err", err)
		}
		return // stale binding — association released meanwhile
	}
	var assoc Association
	if err := json.Unmarshal(rec.Body, &assoc); err != nil {
		h.logger.Warn("pcf: decode association for re-evaluation", "smPolicyId", smPolicyId, "err", err)
		return
	}

	// S-NSSAI must match if the AF provided one (TS 29.513 §6.2 e).
	if bind.SliceInfo != nil {
		if assoc.Context.SliceInfo == nil || !snssaiEqual(*bind.SliceInfo, *assoc.Context.SliceInfo) {
			h.logger.Info("pcf: session binding rejected — S-NSSAI mismatch",
				"supi", bind.Supi, "smPolicyId", smPolicyId)
			return
		}
	}

	newDecision := h.deriveDecision(ctx, &assoc.Context)
	if decisionsEqual(assoc.Decision, newDecision) {
		h.logger.Debug("pcf: re-evaluation — decision unchanged, no UpdateNotify", "smPolicyId", smPolicyId)
		return
	}

	if h.smf == nil {
		h.logger.Warn("pcf: no SMF notify client — re-evaluated decision not delivered, association untouched", "smPolicyId", smPolicyId)
		return
	}

	// Wire view: PCC rules / QoS decisions provisioned before but
	// absent from the re-derived decision are signalled as NULL map
	// entries — TS 29.512 §4.2.6.2.2 removes an entry by setting it to
	// NULL. Only the wire copy carries the NULLs; the persisted
	// association keeps the live entries.
	wire := newDecision
	wire.PccRules = withRemovalNulls(assoc.Decision.PccRules, newDecision.PccRules)
	wire.QosDecs = withRemovalNulls(assoc.Decision.QosDecs, newDecision.QosDecs)
	wire.TraffContDecs = withRemovalNulls(assoc.Decision.TraffContDecs, newDecision.TraffContDecs)

	// Notify FIRST, persist on success. A failed notify leaves the
	// association untouched, so the next trigger re-derives the same
	// change and retries the delivery — the SMF's handler is
	// idempotent. The inverse order would record the new decision as
	// current and change-detection would suppress every retry, leaving
	// the SMF stale for good.
	resourceUri := root + "/npcf-smpolicycontrol/v1/sm-policies/" + smPolicyId
	if err := h.smf.UpdateNotify(ctx, string(assoc.Context.NotificationUri), resourceUri, wire); err != nil {
		h.logger.Warn("pcf: UpdateNotify to SMF failed — association untouched, next trigger retries",
			"smPolicyId", smPolicyId, "notificationUri", string(assoc.Context.NotificationUri), "err", err)
		return
	}
	assoc.Decision = newDecision
	raw, err := json.Marshal(assoc)
	if err != nil {
		h.logger.Error("pcf: encode re-evaluated association", "smPolicyId", smPolicyId, "err", err)
		return
	}
	if err := h.st.PutRecord(ctx, realm, storage, smPolicyId, state.Record{
		Body: raw, ContentType: "application/json",
	}); err != nil {
		// The SMF already applied the delivered decision; the next
		// trigger re-derives, sees a "change" vs the stale record and
		// re-notifies the same decision — idempotent, converges.
		h.logger.Error("pcf: persist re-evaluated association failed after successful notify",
			"smPolicyId", smPolicyId, "err", err)
		return
	}
	h.logger.Info("pcf: SM policy re-evaluated — UpdateNotify sent",
		"smPolicyId", smPolicyId, "notificationUri", string(assoc.Context.NotificationUri))
}

// snssaiEqual compares SST + SD (absent SD on either side matches the
// empty SD, mirroring the policy engine's tolerance).
func snssaiEqual(a, b common.Snssai) bool {
	if a.Sst != b.Sst {
		return false
	}
	ad, bd := "", ""
	if a.Sd != nil {
		ad = *a.Sd
	}
	if b.Sd != nil {
		bd = *b.Sd
	}
	return ad == bd
}

// decisionsEqual compares two decisions structurally (canonical JSON).
func decisionsEqual(a, b gen.SmPolicyDecision) bool {
	ra, errA := json.Marshal(a)
	rb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ra, rb)
}
