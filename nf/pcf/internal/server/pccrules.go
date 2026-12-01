// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Dynamic PCC rules (TS 29.512 §5.6.2.6) — this file projects the
// PCF's two dynamic-QoS sources into the SmPolicyDecision's
// "pccRules" / "qosDecs" maps (§5.6.2.4):
//
//   - static PCC rules from the operator YAML policy (per matched
//     session rule), and
//   - AF application sessions (TS 29.514): each MediaSubComponent
//     (§5.6.2.8) carrying IP flow descriptions ("fDescs") becomes one
//     PCC rule whose SDF template is the flow description list
//     (TS 29.512 §5.6.2.14 FlowInformation) and whose referenced
//     QosData (§5.6.2.8) carries 5QI + MBR/GBR derived from the media
//     type and requested bandwidths.
//
// Session binding of an app session to the SM Policy Association
// follows TS 29.513 §6.2 (SUPI + DNN / S-NSSAI when provided) — the
// same matching the UpdateNotify trigger applies. Because the UDSF
// has no list operation, the PCF keeps a per-SUPI app-session index
// (storage=app-session-index) written at Create and pruned at Delete,
// mirroring the sm-policy binding index.
//
// Rule removal needs no special bookkeeping here: DeleteAppSession
// prunes the index BEFORE re-evaluation, so the re-derived decision
// simply no longer contains the rules; reevaluateAssociation then
// signals the removal to the SMF with NULL map entries per TS 29.512
// §4.2.6.2.2 (see withRemovalNulls).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/policy"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF storage bucket for the SUPI → app-session-IDs index
// (realm=pcf). One record per SUPI; body is appSessionIndex.
const storageAppSessIndex = "app-session-index"

// appSessionIndex lists the Individual Application Session Context
// IDs an AF created for a SUPI, so rule derivation can enumerate them
// (the UDSF key-value surface has no list operation).
type appSessionIndex struct {
	Sessions map[string]bool `json:"sessions"`
}

// indexAppSession records an app-session ID under its SUPI.
// Best-effort: a failed index write degrades PCC-rule derivation for
// this app session, never the AF-facing request.
func (h *Handlers) indexAppSession(ctx context.Context, supi, appSessionID string) {
	if supi == "" {
		return
	}
	idx := appSessionIndex{Sessions: map[string]bool{}}
	if rec, err := h.st.GetRecord(ctx, realm, storageAppSessIndex, supi); err == nil {
		if err := json.Unmarshal(rec.Body, &idx); err != nil || idx.Sessions == nil {
			idx.Sessions = map[string]bool{}
		}
	} else if !errors.Is(err, state.ErrNotFound) {
		h.logger.Warn("pcf: read app-session index", "supi", supi, "err", err)
		return
	}
	if idx.Sessions[appSessionID] {
		return
	}
	idx.Sessions[appSessionID] = true
	h.persistAppSessionIndex(ctx, supi, idx)
}

// unindexAppSession drops an app-session ID from its SUPI's index and
// deletes the record when empty.
func (h *Handlers) unindexAppSession(ctx context.Context, supi, appSessionID string) {
	if supi == "" {
		return
	}
	rec, err := h.st.GetRecord(ctx, realm, storageAppSessIndex, supi)
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("pcf: read app-session index", "supi", supi, "err", err)
		}
		return
	}
	var idx appSessionIndex
	if err := json.Unmarshal(rec.Body, &idx); err != nil || !idx.Sessions[appSessionID] {
		return
	}
	delete(idx.Sessions, appSessionID)
	if len(idx.Sessions) == 0 {
		if err := h.st.DeleteRecord(ctx, realm, storageAppSessIndex, supi); err != nil && !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("pcf: delete app-session index", "supi", supi, "err", err)
		}
		return
	}
	h.persistAppSessionIndex(ctx, supi, idx)
}

func (h *Handlers) persistAppSessionIndex(ctx context.Context, supi string, idx appSessionIndex) {
	raw, err := json.Marshal(idx)
	if err != nil {
		h.logger.Warn("pcf: encode app-session index", "supi", supi, "err", err)
		return
	}
	if err := h.st.PutRecord(ctx, realm, storageAppSessIndex, supi, state.Record{
		Body: raw, ContentType: "application/json",
	}); err != nil {
		h.logger.Warn("pcf: persist app-session index", "supi", supi, "err", err)
	}
}

// ruleSet accumulates the pccRules + qosDecs + traffContDecs maps of
// a decision.
type ruleSet struct {
	rules map[string]*gen.PccRule
	qos   map[string]*gen.QosData
	tc    map[string]*gen.TrafficControlData
}

func (rs *ruleSet) add(rule gen.PccRule, qd gen.QosData) {
	rs.addRule(rule)
	if rs.qos == nil {
		rs.qos = map[string]*gen.QosData{}
	}
	q := qd
	rs.qos[qd.QosId] = &q
}

// addRule records a PCC rule without a QosData decision — the
// routing-only shape (TS 29.512 §4.2.6.2.12: the rule identifies the
// traffic via "flowInfos" and refers to a TrafficControlData; no QoS
// flow binding is implied).
func (rs *ruleSet) addRule(rule gen.PccRule) {
	if rs.rules == nil {
		rs.rules = map[string]*gen.PccRule{}
	}
	r := rule
	rs.rules[rule.PccRuleId] = &r
}

// addTC records a TrafficControlData decision (TS 29.512 §5.6.2.10),
// keyed by tcId in the decision's "traffContDecs" map.
func (rs *ruleSet) addTC(tc gen.TrafficControlData) {
	if rs.tc == nil {
		rs.tc = map[string]*gen.TrafficControlData{}
	}
	t := tc
	rs.tc[tc.TcId] = &t
}

// applyTo folds the accumulated maps onto a decision (nil maps stay
// absent so the no-rules decision is byte-identical to the legacy
// shape).
func (rs *ruleSet) applyTo(d *gen.SmPolicyDecision) {
	if len(rs.rules) > 0 {
		d.PccRules = &rs.rules
	}
	if len(rs.qos) > 0 {
		d.QosDecs = &rs.qos
	}
	if len(rs.tc) > 0 {
		d.TraffContDecs = &rs.tc
	}
}

// staticPccRules renders the matched YAML rule's static PCC rules
// (policy.PccRule → TS 29.512 §5.6.2.6 PccRule + §5.6.2.8 QosData).
func staticPccRules(rs *ruleSet, rule policy.Rule) {
	for _, pr := range rule.PccRules {
		prec := common.Uinteger(pr.Precedence)
		flows := make([]gen.FlowInformation, 0, len(pr.FlowDescs))
		toUE := true
		for i := range pr.FlowDescs {
			fd := pr.FlowDescs[i]
			flows = append(flows, gen.FlowInformation{
				FlowDescription:   &fd,
				PacketFilterUsage: &toUE, // signalled to the UE (§5.6.2.14)
			})
		}
		qosID := "qd-" + pr.RuleID
		fiveQi := common.N5Qi(pr.FiveQi)
		qd := gen.QosData{QosId: qosID, N5qi: &fiveQi}
		setBitRate(&qd.MaxbrUl, pr.MaxbrUl)
		setBitRate(&qd.MaxbrDl, pr.MaxbrDl)
		setBitRate(&qd.GbrUl, pr.GbrUl)
		setBitRate(&qd.GbrDl, pr.GbrDl)
		refs := []string{qosID}
		rs.add(gen.PccRule{
			PccRuleId:  pr.RuleID,
			Precedence: &prec,
			FlowInfos:  &flows,
			RefQosData: &refs,
		}, qd)
	}
}

func setBitRate(dst **common.BitRate, v string) {
	if v == "" {
		return
	}
	br := common.BitRate(v)
	*dst = &br
}

// afMediaTo5QI maps the AF media type to a 5QI (TS 23.503 §6.1.3.2.4
// binding parameter; standardized 5QI characteristics per TS 23.501
// §5.7.4): conversational voice → 5QI 1, conversational video →
// 5QI 2 (both GBR), anything else / unspecified → 5QI 9 (non-GBR).
//
// When the app session invoked a mission-critical service (TS 29.514
// §4.2.2.19 MCPTT / §4.2.2.20 MCVideo), the mission-critical rows of
// TS 23.501 Table 5.7.4-1 apply instead: AUDIO → 5QI 65 (GBR, MC
// user-plane PTT voice), VIDEO → 5QI 67 (GBR, MC video user plane),
// anything else → 5QI 70 (non-GBR, MC data). MC-PTT *signalling*
// pairs 65 with 69 per NOTE 9; the AF's SIP/floor-control flows reach
// the PCF as non-media components and stay on the signalling path.
func afMediaTo5QI(mt *pa.MediaType, mc bool) (fiveQi int, gbr bool) {
	if mc {
		if mt != nil {
			switch *mt {
			case "AUDIO":
				return 65, true
			case "VIDEO":
				return 67, true
			}
		}
		return 70, false
	}
	if mt == nil {
		return 9, false
	}
	switch *mt {
	case "AUDIO":
		return 1, true
	case "VIDEO":
		return 2, true
	default:
		return 9, false
	}
}

// mcArp builds the ARP for a mission-critical PCC rule (TS 23.501
// §5.7.2.2): pre-emption capability enabled and pre-emption
// vulnerability disabled — an MC flow may claim resources from
// lower-priority flows and never loses its own. The priority level
// derives from the AF's "resPrio" (TS 29.514 §5.6.3.4: PRIO_1 lowest
// … PRIO_16 highest) mapped onto the ARP range (§5.7.2.2: 1..15, 1
// highest): level = 17 − PRIO_n, clamped to [1,15]. An absent
// "resPrio" defaults to level 8 — the bottom of the §5.7.2.2
// operator-authorized prioritized band (1–8), so an MC session
// outranks every default-policy flow without claiming
// emergency-grade priority the AF never asked for.
func mcArp(resPrio *pa.ReservPriority) *common.Arp {
	level := 8
	if resPrio != nil {
		var n int
		if _, err := fmt.Sscanf(string(*resPrio), "PRIO_%d", &n); err == nil && n >= 1 && n <= 16 {
			level = 17 - n
			if level > 15 {
				level = 15
			}
		}
	}
	lvl := common.ArpPriorityLevel(level)
	return &common.Arp{
		PriorityLevel: &lvl,
		PreemptCap:    common.MAYPREEMPT,
		PreemptVuln:   common.NOTPREEMPTABLE,
	}
}

// afPccRules derives PCC rules from every app session bound to the SM
// policy context (TS 29.513 §6.2 binding on SUPI + DNN / S-NSSAI).
// One MediaSubComponent with flow descriptions ⇒ one PCC rule; media
// components without "fDescs" carry no SDF template and are skipped
// (the deployed nf/af sends bandwidth-only components — those keep
// acting as pure re-evaluation triggers).
func (h *Handlers) afPccRules(ctx context.Context, rs *ruleSet, ctxData *gen.SmPolicyContextData) {
	supi := string(ctxData.Supi)
	rec, err := h.st.GetRecord(ctx, realm, storageAppSessIndex, supi)
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("pcf: read app-session index", "supi", supi, "err", err)
		}
		return // no app sessions for this UE
	}
	var idx appSessionIndex
	if err := json.Unmarshal(rec.Body, &idx); err != nil {
		h.logger.Warn("pcf: decode app-session index", "supi", supi, "err", err)
		return
	}
	ids := make([]string, 0, len(idx.Sessions))
	for id := range idx.Sessions {
		ids = append(ids, id)
	}
	sort.Strings(ids) // deterministic derivation across replicas

	for _, id := range ids {
		srec, err := h.st.GetRecord(ctx, realm, storageAppSessions, id)
		if err != nil {
			if !errors.Is(err, state.ErrNotFound) {
				h.logger.Warn("pcf: read app-session for rule derivation", "appSessionId", id, "err", err)
			}
			continue // stale index entry
		}
		var sess AppSession
		if err := json.Unmarshal(srec.Body, &sess); err != nil || sess.Context.AscReqData == nil {
			continue
		}
		req := sess.Context.AscReqData
		// Session binding (TS 29.513 §6.2): every parameter the AF
		// provided must match the SM policy context.
		if req.Dnn != nil && *req.Dnn != ctxData.Dnn {
			continue
		}
		if req.SliceInfo != nil {
			if ctxData.SliceInfo == nil || !snssaiEqual(*req.SliceInfo, *ctxData.SliceInfo) {
				continue
			}
		}
		if req.MedComponents == nil {
			continue
		}
		compKeys := make([]string, 0, len(*req.MedComponents))
		for k := range *req.MedComponents {
			compKeys = append(compKeys, k)
		}
		sort.Strings(compKeys)
		// Mission-critical invocation (TS 29.514 §4.2.2.19 / §4.2.2.20
		// MCPTT/MCVideo, plus the internal-AF mcDataId for MCData):
		// any of these marks the whole app session MC — every derived
		// rule takes the MC 5QIs and the prioritized ARP so the session
		// "is prioritized" as the clause requires.
		mcSvc := req.McpttId != nil || req.McVideoId != nil || req.McDataId != nil
		var arp *common.Arp
		if mcSvc {
			arp = mcArp(req.ResPrio)
		}
		for _, ck := range compKeys {
			mc := (*req.MedComponents)[ck]
			mediaComponentRules(rs, id, &mc, req.AfRoutReq, mcSvc, arp)
		}
	}
}

// effectiveRouting resolves the AfRoutingRequirement that applies to a
// media component: the component-level "afRoutReq" takes precedence
// over the AppSessionContextReqData-level one (TS 29.514 §4.2.2.8:
// "When provided at both levels, the 'afRoutReq' attribute value in
// the 'medComponents' attribute shall have precedence"). Returns nil
// when neither carries routeToLocs.
func effectiveRouting(mc *pa.MediaComponent, reqLevel *pa.AfRoutingRequirement) *pa.AfRoutingRequirement {
	for _, arr := range []*pa.AfRoutingRequirement{mc.AfRoutReq, reqLevel} {
		if arr != nil && arr.RouteToLocs != nil && len(*arr.RouteToLocs) > 0 {
			return arr
		}
	}
	return nil
}

// mediaComponentRules projects one MediaComponent's subcomponents
// into PCC rules. The rule/QosData IDs are deterministic in
// (appSessionId, medCompN, fNum) so re-derivation on any replica
// yields identical maps (change detection relies on it).
//
// AF influence on traffic routing (TS 29.512 §4.2.6.2.12): when the
// component (or the app session, §4.2.2.8 precedence) carries an
// "afRoutReq" with routeToLocs, each derived rule references a
// TrafficControlData decision ("refTcData" → "traffContDecs")
// carrying those routeToLocs. A component that requests ONLY routing
// (no media type, no bandwidths at either level) derives routing-only
// rules — flowInfos + refTcData, no refQosData/QosData — so the SMF
// steers the traffic (UL CL, TS 23.501 §5.6.4) without binding a
// dedicated QoS flow (no NAS impact).
func mediaComponentRules(rs *ruleSet, appSessionID string, mc *pa.MediaComponent, reqRouting *pa.AfRoutingRequirement, mcSvc bool, arp *common.Arp) {
	if mc.MedSubComps == nil {
		return // no flow descriptions — nothing to build an SDF from
	}
	if mc.FStatus != nil && *mc.FStatus == "REMOVED" {
		return
	}
	fiveQiVal, gbr := afMediaTo5QI(mc.MedType, mcSvc)
	routing := effectiveRouting(mc, reqRouting)
	routingOnly := routing != nil && mc.MedType == nil && mc.MarBwUl == nil && mc.MarBwDl == nil

	subKeys := make([]string, 0, len(*mc.MedSubComps))
	for k := range *mc.MedSubComps {
		subKeys = append(subKeys, k)
	}
	sort.Strings(subKeys)
	for _, sk := range subKeys {
		sub := (*mc.MedSubComps)[sk]
		if sub.FDescs == nil || len(*sub.FDescs) == 0 {
			continue
		}
		if sub.FStatus != nil && *sub.FStatus == "REMOVED" {
			continue
		}
		ruleID := fmt.Sprintf("af-%s-%d-%d", appSessionID, mc.MedCompN, sub.FNum)
		qosID := "qd-" + ruleID
		// Precedence: AF media flows evaluate before the match-all
		// default (NAS precedence 255) and after operator statics
		// (typically < 100). Deterministic per subcomponent.
		prec := common.Uinteger(100 + sub.FNum)

		toUE := true
		flows := make([]gen.FlowInformation, 0, len(*sub.FDescs))
		for i := range *sub.FDescs {
			fd := (*sub.FDescs)[i]
			flows = append(flows, gen.FlowInformation{
				FlowDescription:   &fd,
				PacketFilterUsage: &toUE,
			})
		}

		rule := gen.PccRule{
			PccRuleId:  ruleID,
			Precedence: &prec,
			FlowInfos:  &flows,
		}
		// Traffic control decision (TS 29.512 §5.6.2.10): tcId is
		// deterministic in the rule id; the routeToLocs are the AF's
		// verbatim (§4.2.6.2.12: DNAI + routeProfId and/or routeInfo).
		if routing != nil {
			tcID := "tc-" + ruleID
			tcRefs := []string{tcID}
			rule.RefTcData = &tcRefs
			locs := append([]common.RouteToLocation(nil), *routing.RouteToLocs...)
			rs.addTC(gen.TrafficControlData{TcId: tcID, RouteToLocs: &locs})
		}
		if routingOnly && sub.MarBwUl == nil && sub.MarBwDl == nil {
			// Routing-only rule: no referenced QosData ⇒ the SMF
			// installs no dedicated QoS flow (nothing UE-visible).
			rs.addRule(rule)
			continue
		}

		fiveQi := common.N5Qi(fiveQiVal)
		qd := gen.QosData{QosId: qosID, N5qi: &fiveQi, Arp: arp}
		// MBR: subcomponent bandwidth wins over the component's.
		mbrUl, mbrDl := sub.MarBwUl, sub.MarBwDl
		if mbrUl == nil {
			mbrUl = mc.MarBwUl
		}
		if mbrDl == nil {
			mbrDl = mc.MarBwDl
		}
		qd.MaxbrUl, qd.MaxbrDl = mbrUl, mbrDl
		if gbr {
			// GBR media (voice/video): guarantee the requested
			// bandwidth — GFBR = MFBR when the AF states no separate
			// minimum (TS 29.512 §5.6.2.8 gbrUl/gbrDl).
			qd.GbrUl, qd.GbrDl = mbrUl, mbrDl
		}
		refs := []string{qosID}
		rule.RefQosData = &refs
		rs.add(rule, qd)
	}
}

// withRemovalNulls prepares the UpdateNotify wire view of a map-typed
// decision attribute: entries present in the previously provisioned
// decision but absent from the re-derived one are carried as NULL map
// entries — TS 29.512 §4.2.6.2.2: a map entry is removed by setting
// it to NULL. The persisted decision keeps only the live entries.
func withRemovalNulls[T any](old, cur *map[string]*T) *map[string]*T {
	if old == nil {
		return cur // nothing previously provisioned — no removals
	}
	out := map[string]*T{}
	if cur != nil {
		for k, v := range *cur {
			out[k] = v
		}
	}
	removed := false
	for k := range *old {
		if _, ok := out[k]; !ok {
			out[k] = nil // NULL entry — remove at the SMF
			removed = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	if !removed && cur != nil {
		return cur
	}
	return &out
}
