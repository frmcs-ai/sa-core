// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// afnotify.go closes the reverse AF-notification loop of
// Npcf_PolicyAuthorization: when the SMF reports a PCC-rule enforcement
// outcome on the SM Policy Association (Npcf_SMPolicyControl_Update,
// TS 29.512 §4.2.4 ruleReports — server.go UpdateSMPolicy), the PCF maps
// each reported rule id back to the owning AF application session +
// media component and, if the AF subscribed to the matching event,
// POSTs an EventsNotification to the AF's notifUri
// (Npcf_PolicyAuthorization_Notify, TS 29.514 §4.2.5.2).
//
// Correlation: the dynamic PCC rule id the PCF minted for an AF media
// flow is "af-{appSessionId}-{medCompN}-{fNum}" (pccrules.go
// mediaComponentRules), so the app-session id and the media component
// number are recoverable straight from the reported rule id — no extra
// index. The AF subscription (events + notifUri) rides the persisted
// AppSession (AscReqData.EvSubsc, §5.6.2.6), written at Create/Update.
//
// Event mapping (TS 29.512 §4.2.4.7 / §4.2.4.16 ↔ TS 29.514 §5.6.3.7):
//   - ruleStatus ACTIVE   → SUCCESSFUL_RESOURCES_ALLOCATION (the QoS
//     flow was admitted — the AF may release SIP preconditions),
//   - ruleStatus INACTIVE → FAILED_RESOURCES_ALLOCATION (the flow was
//     refused/removed).
//
// Best-effort delivery: an AF that does not answer only logs — no PCF
// state is touched (the report was already served).
package server

import (
	"context"
	"sort"
	"strconv"
	"strings"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
)

// AFNotifyClient is the PCF-side Npcf_PolicyAuthorization_Notify surface
// (internal/client.AFNotifier). Optional — set via WithAFNotify; nil ⇒
// ruleReports are received but not fanned out to AFs (legacy behaviour).
type AFNotifyClient interface {
	Notify(ctx context.Context, notifUri string, notif pa.EventsNotification) error
}

// WithAFNotify enables Npcf_PolicyAuthorization_Notify delivery to the
// AF's evSubsc.notifUri. Returns the receiver for chaining.
func (h *Handlers) WithAFNotify(af AFNotifyClient) *Handlers {
	h.af = af
	return h
}

// ruleTarget is a reported rule resolved back to its AF owner.
type ruleTarget struct {
	appSessionID string
	medCompN     int
	fNum         int
	event        pa.AfEvent
}

// notifyAFFromRuleReports fans the SMF's ruleReports out to the owning
// AFs (TS 29.514 §4.2.5.2). Best-effort: every failure logs and
// continues — the SMF's report was already answered. No-op when no AF
// notify client is wired.
func (h *Handlers) notifyAFFromRuleReports(ctx context.Context, root string, reports []gen.RuleReport) {
	if h.af == nil || len(reports) == 0 {
		return
	}

	// Group the resolved targets per (appSessionId, event): one
	// EventsNotification per app session carries all its affected flows.
	type key struct {
		appSessionID string
		event        pa.AfEvent
	}
	grouped := map[key][]ruleTarget{}
	order := []key{}
	for _, rep := range reports {
		event, ok := afEventForStatus(rep.RuleStatus)
		if !ok {
			continue
		}
		for _, ruleID := range rep.PccRuleIds {
			appSessionID, medCompN, fNum, ok := parseAFRuleID(ruleID)
			if !ok {
				continue // static / UE-side rule — no AF owner
			}
			k := key{appSessionID: appSessionID, event: event}
			if _, seen := grouped[k]; !seen {
				order = append(order, k)
			}
			grouped[k] = append(grouped[k], ruleTarget{
				appSessionID: appSessionID, medCompN: medCompN, fNum: fNum, event: event,
			})
		}
	}

	for _, k := range order {
		h.notifyOneAppSession(ctx, root, k.appSessionID, k.event, grouped[k])
	}
}

// notifyOneAppSession loads the app session, checks the AF subscribed to
// the event, and POSTs the EventsNotification.
func (h *Handlers) notifyOneAppSession(ctx context.Context, root, appSessionID string, event pa.AfEvent, targets []ruleTarget) {
	sess, ok := h.loadAppSession(ctx, appSessionID)
	if !ok {
		return // stale rule / app session already deleted
	}
	if sess.Context.AscReqData == nil {
		return
	}
	notifUri, subscribed := afSubscription(sess.Context.AscReqData.EvSubsc, event)
	if !subscribed {
		h.logger.Debug("pcf: AF not subscribed to event — no notify",
			"appSessionId", appSessionID, "event", event)
		return
	}
	if notifUri == "" {
		h.logger.Warn("pcf: AF subscribed but supplied no evSubsc.notifUri — cannot notify",
			"appSessionId", appSessionID, "event", event)
		return
	}

	notif := pa.EventsNotification{
		EvNotifs: []pa.AfEventNotification{{
			Event: event,
			Flows: flowsFromTargets(targets),
		}},
	}
	if root != "" {
		uri := common.Uri(root + "/npcf-policyauthorization/v1/app-sessions/" + appSessionID)
		notif.EvSubsUri = &uri
	}

	if err := h.af.Notify(ctx, notifUri, notif); err != nil {
		h.logger.Warn("pcf: Npcf_PolicyAuthorization_Notify to AF failed — best-effort, no state touched",
			"appSessionId", appSessionID, "event", event, "notifUri", notifUri, "err", err)
		return
	}
	h.logger.Info("pcf: notified AF of resource-allocation outcome (TS 29.514 §4.2.5.2)",
		"appSessionId", appSessionID, "event", event, "notifUri", notifUri)
}

// afEventForStatus maps a reported PCC-rule status to the AF event
// (TS 29.512 §4.2.4.7/§4.2.4.16 ↔ TS 29.514 §5.6.3.7). QOS_NOTIF and
// other statuses are not derived from a plain install/remove outcome.
func afEventForStatus(status gen.RuleStatus) (pa.AfEvent, bool) {
	switch status {
	case gen.ACTIVE:
		return pa.SUCCESSFULRESOURCESALLOCATION, true
	case gen.INACTIVE:
		return pa.FAILEDRESOURCESALLOCATION, true
	default:
		return "", false
	}
}

// afSubscription reports whether the AF subscribed to event and returns
// the notifUri to address (TS 29.514 §5.6.2.6 EventsSubscReqData).
func afSubscription(sub *pa.EventsSubscReqData, event pa.AfEvent) (notifUri string, subscribed bool) {
	if sub == nil {
		return "", false
	}
	for _, e := range sub.Events {
		if e.Event == event {
			if sub.NotifUri != nil {
				notifUri = string(*sub.NotifUri)
			}
			return notifUri, true
		}
	}
	return "", false
}

// parseAFRuleID reverses the "af-{appSessionId}-{medCompN}-{fNum}"
// scheme (pccrules.go). The appSessionId is a UUID (contains hyphens),
// so the numeric medCompN / fNum are taken from the LAST two hyphen
// fields and the appSessionId is everything between the "af-" prefix and
// them. Returns ok=false for a rule id that is not AF-owned.
func parseAFRuleID(ruleID string) (appSessionID string, medCompN, fNum int, ok bool) {
	if !strings.HasPrefix(ruleID, "af-") {
		return "", 0, 0, false
	}
	rest := ruleID[len("af-"):]
	lastDash := strings.LastIndex(rest, "-")
	if lastDash < 0 {
		return "", 0, 0, false
	}
	fNum, err := strconv.Atoi(rest[lastDash+1:])
	if err != nil {
		return "", 0, 0, false
	}
	head := rest[:lastDash]
	prevDash := strings.LastIndex(head, "-")
	if prevDash < 0 {
		return "", 0, 0, false
	}
	medCompN, err = strconv.Atoi(head[prevDash+1:])
	if err != nil {
		return "", 0, 0, false
	}
	appSessionID = head[:prevDash]
	if appSessionID == "" {
		return "", 0, 0, false
	}
	return appSessionID, medCompN, fNum, true
}

// flowsFromTargets projects the resolved rule targets onto the affected-
// flows list (TS 29.514 §5.6.2.21 Flows), grouped by media component
// with sorted flow numbers — deterministic across replicas.
func flowsFromTargets(targets []ruleTarget) *[]pa.Flows {
	byComp := map[int]map[int]bool{}
	for _, t := range targets {
		if byComp[t.medCompN] == nil {
			byComp[t.medCompN] = map[int]bool{}
		}
		byComp[t.medCompN][t.fNum] = true
	}
	comps := make([]int, 0, len(byComp))
	for c := range byComp {
		comps = append(comps, c)
	}
	sort.Ints(comps)
	out := make([]pa.Flows, 0, len(comps))
	for _, c := range comps {
		fNums := make([]int, 0, len(byComp[c]))
		for f := range byComp[c] {
			fNums = append(fNums, f)
		}
		sort.Ints(fNums)
		fl := pa.Flows{MedCompN: c}
		if len(fNums) > 0 {
			fl.FNums = &fNums
		}
		out = append(out, fl)
	}
	if len(out) == 0 {
		return nil
	}
	return &out
}
