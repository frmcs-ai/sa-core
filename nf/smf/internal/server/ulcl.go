// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// ULCL insertion — AF influence on traffic routing (TS 23.502 §4.3.6)
// enforced as an Uplink Classifier (TS 23.501 §5.6.4.2) in front of a
// local PDU Session Anchor at the target DNAI (the "session breakout"
// connectivity model of TS 23.548 §4.3):
//
//   - The PCF marks a PCC rule with "refTcData" → TrafficControlData
//     whose "routeToLocs" lists DNAIs (TS 29.512 §5.6.2.10,
//     §4.2.6.2.12).
//   - The SMF matches the DNAI against its configured local-PSA map
//     (one local UPF per DNAI, TS 23.548 §6.2.3 session breakout).
//   - On a match it inserts the classifier: a second PFCP session on
//     the local UPF (PSA2) plus breakout UL/DL PDRs on the session's
//     anchor UPF (which keeps acting as PSA1 — TS 29.244 §5.17.2
//     NOTE 2). See internal/n4/ulcl.go for the exact N4 shapes.
//
// Invisible to the UE by design (TS 23.501 §5.6.4.2: "the UE is
// unaware of the traffic diversion by the UL CL" — same PDU session,
// same UE IP address, no N1 signalling). The whole topology is
// persisted in the UDSF SM context (ULCLBinding) so a peer replica
// can tear it down and the UPF-restart recovery sweep can restore
// both legs.
package server

import (
	"context"
	"fmt"
	"net/netip"

	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
)

// ulclPDRBase / ulclFARBase are the anchor-side N4 resource ID spaces
// for classifier rules: PDR IDs 300+2s/301+2s and FAR IDs 16+s (slot
// s). Disjoint from the default rules (PDR 1/2, FAR 1/2) and the
// dedicated-QoS-flow PDRs (100+2q..227, qosflow.go flowIDs).
const (
	ulclPDRBase = 300
	ulclFARBase = 16
	ulclSlots   = 16
)

// ULCLN4Client is the narrow N4 surface a local PSA needs
// (internal/n4.Client — one client per local UPF).
type ULCLN4Client interface {
	EstablishLocalPSA(ctx context.Context, p n4.LocalPSAParams) (n4.LocalPSAResult, error)
	DeleteSession(ctx context.Context, upSEID uint64) error
}

// LocalPSA is one configured local PDU Session Anchor: the DNAI it
// serves (TS 23.501 §5.6.7 — the identifier for the access to the
// local DN), its N4 endpoint, the local N6 network instance, and the
// dialed PFCP client.
type LocalPSA struct {
	DNAI string
	// N4Addr is the local UPF's PFCP endpoint — the identity of the
	// per-PSA session index (recovery) and of the heartbeat supervisor.
	N4Addr string
	// NetworkInstance is the local DN's N6 network instance; empty
	// falls back to the session's DNN.
	NetworkInstance string
	Client          ULCLN4Client
}

// WithLocalPSAs enables ULCL insertion for the configured DNAIs.
// Returns the receiver for chaining. Nil/empty (the default) keeps
// every session single-anchor, byte-identical to the legacy flow.
func (h *Handlers) WithLocalPSAs(psas map[string]LocalPSA) *Handlers {
	h.localPSAs = psas
	return h
}

// ULCLBinding is the persisted classifier topology for one PCC rule —
// everything a peer replica (or the recovery sweep) needs to tear it
// down or re-create either leg:
type ULCLBinding struct {
	PCCRuleID string `json:"pccRuleId"`
	DNAI      string `json:"dnai"`
	// PSAN4Addr keys the local UPF (config LocalPSA.N4Addr) — how a
	// replica resolves the right N4 client after failover.
	PSAN4Addr       string `json:"psaN4Addr"`
	NetworkInstance string `json:"networkInstance"`
	// Anchor-side (ULCL) N4 resources.
	ULPDRID    uint16   `json:"ulPdrId"`
	DLPDRID    uint16   `json:"dlPdrId"`
	FARID      uint32   `json:"farId"`
	Precedence uint32   `json:"precedence"`
	FlowDescs  []string `json:"flowDescs"` // rule SDF, as provisioned
	// ULCLN9TEID/Addr — the anchor's N9 endpoint the PSA2 downlink
	// targets (allocated by CreateULCLDownlink, preserved across
	// anchor restarts via CP-provided F-TEID).
	ULCLN9TEID uint32 `json:"ulclN9Teid"`
	ULCLN9Addr string `json:"ulclN9Addr"`
	// PSA2-side session identity + its N9 endpoint the anchor's
	// breakout FAR targets.
	PSACPSEID uint64 `json:"psaCpSeid"`
	PSAUPSEID uint64 `json:"psaUpSeid"`
	PSAN9TEID uint32 `json:"psaN9Teid"`
	PSAN9Addr string `json:"psaN9Addr"`
}

// ulclWant is one classifier the current decision asks for.
type ulclWant struct {
	ruleID     string
	dnai       string
	precedence uint32
	flowDescs  []string
}

// ulclWants projects a policy decision onto the wanted classifier
// set, honouring the map-overlay semantics of TS 29.512 §4.2.6.2.2
// (mirroring flowsFromDecision): bindings for rules untouched by this
// decision persist; a NULL pccRules entry, a rule re-provisioned
// without "refTcData", or a NULL traffContDecs entry removes the
// classifier; a rule whose refTcData resolves to routeToLocs with a
// DNAI in the configured local-PSA map wants one.
func ulclWants(d *npcf.SmPolicyDecision, current []ULCLBinding, psas map[string]LocalPSA) []ulclWant {
	if len(psas) == 0 {
		return nil
	}
	// Start from the current bindings (carried-by-reference rules stay).
	wants := make(map[string]ulclWant, len(current))
	for _, b := range current {
		wants[b.PCCRuleID] = ulclWant{ruleID: b.PCCRuleID, dnai: b.DNAI, precedence: b.Precedence, flowDescs: b.FlowDescs}
	}
	if d == nil || d.PccRules == nil {
		return orderedWants(wants, current)
	}
	// tcRemoved marks NULL traffContDecs entries (§4.2.6.2.2 removal).
	tcRemoved := map[string]bool{}
	if d.TraffContDecs != nil {
		for id, tc := range *d.TraffContDecs {
			if tc == nil {
				tcRemoved[id] = true
			}
		}
	}
	for id, rule := range *d.PccRules {
		if rule == nil {
			delete(wants, id) // NULL entry — rule removed
			continue
		}
		// Re-provisioned rule: its refTcData is authoritative.
		delete(wants, id)
		if rule.RefTcData == nil || len(*rule.RefTcData) == 0 {
			continue
		}
		tcID := (*rule.RefTcData)[0]
		if tcRemoved[tcID] {
			continue
		}
		dnai, ok := resolveDNAI(d, tcID, psas)
		if !ok {
			continue
		}
		w := ulclWant{ruleID: id, dnai: dnai, precedence: 100}
		if rule.Precedence != nil {
			w.precedence = uint32(*rule.Precedence)
		}
		if rule.FlowInfos != nil {
			for _, fi := range *rule.FlowInfos {
				if fi.FlowDescription != nil && *fi.FlowDescription != "" {
					w.flowDescs = append(w.flowDescs, *fi.FlowDescription)
				}
			}
		}
		if len(w.flowDescs) == 0 {
			continue // no SDF — nothing to classify on
		}
		wants[id] = w
	}
	return orderedWants(wants, current)
}

// orderedWants renders the want map deterministically: current-binding
// order first, then new rules sorted by id.
func orderedWants(wants map[string]ulclWant, current []ULCLBinding) []ulclWant {
	out := make([]ulclWant, 0, len(wants))
	seen := map[string]bool{}
	for _, b := range current {
		if w, ok := wants[b.PCCRuleID]; ok {
			out = append(out, w)
			seen[b.PCCRuleID] = true
		}
	}
	rest := make([]string, 0, len(wants))
	for id := range wants {
		if !seen[id] {
			rest = append(rest, id)
		}
	}
	sortStrings(rest)
	for _, id := range rest {
		out = append(out, wants[id])
	}
	return out
}

// sortStrings is a dependency-free insertion sort (the want sets are
// tiny; avoids pulling sort into the hot import graph for one call).
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// resolveDNAI finds the first routeToLocs DNAI of the referenced
// TrafficControlData that this SMF has a local PSA for (TS 29.512
// §4.2.6.2.12: each RouteToLocation carries the DNAI "to indicate the
// location of the application towards which the traffic routing is
// applied").
func resolveDNAI(d *npcf.SmPolicyDecision, tcID string, psas map[string]LocalPSA) (string, bool) {
	if d.TraffContDecs == nil {
		return "", false
	}
	tc := (*d.TraffContDecs)[tcID]
	if tc == nil || tc.RouteToLocs == nil {
		return "", false
	}
	for _, loc := range *tc.RouteToLocs {
		if _, ok := psas[string(loc.Dnai)]; ok {
			return string(loc.Dnai), true
		}
	}
	return "", false
}

// ulclSlot returns the lowest free classifier slot (N4 resource IDs).
func ulclSlot(current []ULCLBinding) (int, error) {
	used := map[uint16]bool{}
	for _, b := range current {
		used[b.ULPDRID] = true
	}
	for s := 0; s < ulclSlots; s++ {
		if !used[uint16(ulclPDRBase+2*s)] {
			return s, nil
		}
	}
	return 0, fmt.Errorf("ulcl: classifier slots exhausted (%d)", ulclSlots)
}

// applyULCL reconciles the session's classifier set against a policy
// decision: it computes the wanted set, removes obsolete classifiers
// and inserts new ones, updating smCtx.ULCLs in place. Best-effort
// per classifier (a failed insertion is logged and skipped — the PCF
// re-notifies until the decision converges, mirroring the QoS-flow
// legs). Returns true when anything changed.
func (h *Handlers) applyULCL(ctx context.Context, smCtx *SMContext, d *npcf.SmPolicyDecision) bool {
	if len(h.localPSAs) == 0 {
		return false
	}
	wants := ulclWants(d, smCtx.ULCLs, h.localPSAs)
	wantBy := map[string]ulclWant{}
	for _, w := range wants {
		wantBy[w.ruleID] = w
	}

	changed := false
	// Removals (rule gone, DNAI changed, or SDF changed). The kept set
	// is committed to smCtx BEFORE the teardowns run so removeULCL's
	// per-PSA index pruning sees the post-removal binding set.
	var kept, removed []ULCLBinding
	for _, b := range smCtx.ULCLs {
		w, ok := wantBy[b.PCCRuleID]
		if ok && w.dnai == b.DNAI && sameStrings(w.flowDescs, b.FlowDescs) && w.precedence == b.Precedence {
			kept = append(kept, b)
			continue
		}
		removed = append(removed, b)
	}
	smCtx.ULCLs = kept
	for _, b := range removed {
		h.removeULCL(ctx, smCtx, b)
		changed = true
	}

	// Insertions.
	have := map[string]bool{}
	for _, b := range smCtx.ULCLs {
		have[b.PCCRuleID] = true
	}
	for _, w := range wants {
		if have[w.ruleID] {
			continue
		}
		b, err := h.insertULCL(ctx, smCtx, w)
		if err != nil {
			h.logger.Error("smf: ULCL insertion failed", "ref", smCtx.Ref, "rule", w.ruleID, "dnai", w.dnai, "err", err)
			continue
		}
		smCtx.ULCLs = append(smCtx.ULCLs, *b)
		changed = true
		h.logger.Info("smf: ULCL inserted (TS 23.501 §5.6.4.2)",
			"ref", smCtx.Ref, "rule", w.ruleID, "dnai", w.dnai,
			"ulclN9Teid", b.ULCLN9TEID, "psaN9Teid", b.PSAN9TEID, "psaUpSeid", b.PSAUPSEID)
	}
	return changed
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// insertULCL performs the three-step insertion (internal/n4/ulcl.go):
// anchor DL PDR (N9 endpoint allocation) → local PSA session → anchor
// breakout UL PDR/FAR. Rollback on partial failure keeps both UPFs
// consistent with the (unchanged) persisted context.
func (h *Handlers) insertULCL(ctx context.Context, smCtx *SMContext, w ulclWant) (*ULCLBinding, error) {
	psa, ok := h.localPSAs[w.dnai]
	if !ok {
		return nil, fmt.Errorf("ulcl: no local PSA configured for DNAI %q", w.dnai)
	}
	slot, err := ulclSlot(smCtx.ULCLs)
	if err != nil {
		return nil, err
	}
	ni := psa.NetworkInstance
	if ni == "" {
		ni = smCtx.DNN
	}
	b := ULCLBinding{
		PCCRuleID:       w.ruleID,
		DNAI:            w.dnai,
		PSAN4Addr:       psa.N4Addr,
		NetworkInstance: ni,
		ULPDRID:         uint16(ulclPDRBase + 2*slot),
		DLPDRID:         uint16(ulclPDRBase + 2*slot + 1),
		FARID:           uint32(ulclFARBase + slot),
		Precedence:      w.precedence,
		FlowDescs:       w.flowDescs,
		PSACPSEID:       cpSEID(smCtx.Ref + "|ulcl|" + w.dnai + "|" + w.ruleID),
	}

	ueIP, err := netip.ParseAddr(smCtx.UEIPv4)
	if err != nil {
		return nil, fmt.Errorf("ulcl: bad stored UE IP: %w", err)
	}

	// 1. Anchor allocates the N9 endpoint PSA2's downlink will target.
	ulclTEID, ulclAddr, err := h.n4cFor(smCtx.UpfID).CreateULCLDownlink(ctx, smCtx.UPSEID, b.DLPDRID, smCtx.DNN, 0, netip.Addr{})
	if err != nil {
		return nil, fmt.Errorf("ulcl: anchor downlink PDR: %w", err)
	}
	b.ULCLN9TEID, b.ULCLN9Addr = ulclTEID, ulclAddr.String()

	// 2. Local PSA session — its DL FAR targets the anchor's N9
	//    endpoint from step 1.
	res, err := psa.Client.EstablishLocalPSA(ctx, n4.LocalPSAParams{
		CPSEID:          b.PSACPSEID,
		SUPI:            smCtx.SUPI,
		PDUSessionID:    smCtx.PDUSessionID,
		UEIP:            ueIP,
		NetworkInstance: ni,
		ULCLTEID:        ulclTEID,
		ULCLAddr:        ulclAddr,
	})
	if err != nil {
		_ = h.n4cFor(smCtx.UpfID).RemoveULCL(ctx, smCtx.UPSEID, 0, b.DLPDRID, 0) // best-effort rollback of step 1
		return nil, fmt.Errorf("ulcl: local PSA establishment (%s): %w", psa.N4Addr, err)
	}
	b.PSAUPSEID, b.PSAN9TEID, b.PSAN9Addr = res.UPSEID, res.N9TEID, res.N9Addr.String()

	// 3. Anchor breakout leg: the rule's UL SDF at the rule's
	//    precedence, forwarding into PSA2's N9 tunnel.
	ulDescs, _ := directionalDescs(w.flowDescs)
	if len(ulDescs) == 0 {
		ulDescs = w.flowDescs // unparseable descs — install verbatim
	}
	if err := h.n4cFor(smCtx.UpfID).CreateULCLUplink(ctx, smCtx.UPSEID, b.ULPDRID, b.FARID, b.Precedence,
		smCtx.DNN, ulDescs, res.N9TEID, res.N9Addr); err != nil {
		_ = psa.Client.DeleteSession(ctx, res.UPSEID)
		_ = h.n4cFor(smCtx.UpfID).RemoveULCL(ctx, smCtx.UPSEID, 0, b.DLPDRID, 0)
		return nil, fmt.Errorf("ulcl: anchor breakout PDR/FAR: %w", err)
	}

	// Per-PSA session index — the local UPF's restart-recovery
	// enumeration key (same pattern as the anchor's index).
	h.indexAddKey(ctx, psa.N4Addr, smCtx.Ref)
	// A DLDR from the PSA carries the PSA's own CP-SEID, which no scan
	// can invert (it hashes ref+"|ulcl|..."); the direct record is the
	// only way that report resolves to this SM context.
	if err := h.seidRecordPut(ctx, b.PSACPSEID, smCtx.Ref); err != nil {
		h.logger.Warn("smf: persist n4 seid record (ulcl psa)", "ref", smCtx.Ref, "err", err)
	}
	return &b, nil
}

// removeULCL tears one classifier down (TS 29.244 §5.17.2 removal):
// anchor-side Remove PDR/FAR, then Session Deletion on the local PSA.
// Best-effort on both legs — a UPF that lost the session anyway must
// not wedge the policy reconciliation.
func (h *Handlers) removeULCL(ctx context.Context, smCtx *SMContext, b ULCLBinding) {
	if err := h.n4cFor(smCtx.UpfID).RemoveULCL(ctx, smCtx.UPSEID, b.ULPDRID, b.DLPDRID, b.FARID); err != nil {
		h.logger.Warn("smf: ULCL anchor rule removal failed", "ref", smCtx.Ref, "rule", b.PCCRuleID, "err", err)
	}
	if psa, ok := h.psaByAddr(b.PSAN4Addr); ok {
		if err := psa.Client.DeleteSession(ctx, b.PSAUPSEID); err != nil {
			h.logger.Warn("smf: ULCL local PSA deletion failed",
				"ref", smCtx.Ref, "psa", b.PSAN4Addr, "upSeid", b.PSAUPSEID, "err", err)
		}
	} else {
		h.logger.Warn("smf: ULCL local PSA no longer configured — session leaked on UPF",
			"ref", smCtx.Ref, "psa", b.PSAN4Addr)
	}
	h.seidRecordDelete(ctx, b.PSACPSEID)
	// Prune the per-PSA index if no surviving binding (b is already
	// out of smCtx.ULCLs — applyULCL commits the kept set first) still
	// uses that PSA.
	last := true
	for _, o := range smCtx.ULCLs {
		if o.PSAN4Addr == b.PSAN4Addr {
			last = false
			break
		}
	}
	if last {
		h.indexRemoveKey(ctx, b.PSAN4Addr, smCtx.Ref)
	}
	h.logger.Info("smf: ULCL removed", "ref", smCtx.Ref, "rule", b.PCCRuleID, "dnai", b.DNAI)
}

// releaseULCLs drops every local-PSA session at PDU session release.
// The anchor-side classifier rules die with the anchor session's
// §7.5.6 deletion — only the second sessions need explicit teardown.
func (h *Handlers) releaseULCLs(ctx context.Context, smCtx *SMContext) {
	for _, b := range smCtx.ULCLs {
		if psa, ok := h.psaByAddr(b.PSAN4Addr); ok {
			if err := psa.Client.DeleteSession(ctx, b.PSAUPSEID); err != nil {
				h.logger.Warn("smf: ULCL local PSA deletion failed at release",
					"ref", smCtx.Ref, "psa", b.PSAN4Addr, "err", err)
			}
		}
		h.indexRemoveKey(ctx, b.PSAN4Addr, smCtx.Ref)
	}
}

// psaByAddr resolves a configured local PSA by its N4 endpoint (the
// persisted binding key).
func (h *Handlers) psaByAddr(addr string) (LocalPSA, bool) {
	for _, psa := range h.localPSAs {
		if psa.N4Addr == addr {
			return psa, true
		}
	}
	return LocalPSA{}, false
}

// restoreULCLAnchor re-creates the anchor-side classifier rules after
// an ANCHOR UPF restart (called from restoreOne, which just re-created
// the default session): the DL PDR with the CP-PROVIDED N9 F-TEID —
// preserving the endpoint the (surviving) local PSA's downlink FAR
// still targets — and the breakout UL PDR/FAR toward the persisted
// PSA2 N9 endpoint.
func (h *Handlers) restoreULCLAnchor(ctx context.Context, smCtx *SMContext) error {
	for _, b := range smCtx.ULCLs {
		n9Addr, err := netip.ParseAddr(b.ULCLN9Addr)
		if err != nil {
			return fmt.Errorf("ulcl restore: bad stored ULCL N9 addr %q: %w", b.ULCLN9Addr, err)
		}
		if _, _, err := h.n4cFor(smCtx.UpfID).CreateULCLDownlink(ctx, smCtx.UPSEID, b.DLPDRID, smCtx.DNN, b.ULCLN9TEID, n9Addr); err != nil {
			return fmt.Errorf("ulcl restore: anchor downlink PDR (rule %s): %w", b.PCCRuleID, err)
		}
		psaAddr, err := netip.ParseAddr(b.PSAN9Addr)
		if err != nil {
			return fmt.Errorf("ulcl restore: bad stored PSA N9 addr %q: %w", b.PSAN9Addr, err)
		}
		ulDescs, _ := directionalDescs(b.FlowDescs)
		if len(ulDescs) == 0 {
			ulDescs = b.FlowDescs
		}
		if err := h.n4cFor(smCtx.UpfID).CreateULCLUplink(ctx, smCtx.UPSEID, b.ULPDRID, b.FARID, b.Precedence,
			smCtx.DNN, ulDescs, b.PSAN9TEID, psaAddr); err != nil {
			return fmt.Errorf("ulcl restore: anchor breakout PDR/FAR (rule %s): %w", b.PCCRuleID, err)
		}
	}
	return nil
}

// RestoreLocalPSASessions re-creates every local-PSA PFCP session this
// SMF owns on the restarted local UPF identified by its N4 endpoint —
// the per-PSA analogue of RestoreN4Sessions, driven by the same
// heartbeat / Recovery Time Stamp supervision (TS 29.244 §8.2.65).
// The session is re-established with the CP-PROVIDED N9 F-TEID so the
// anchor's breakout FAR keeps targeting a live tunnel, and its DL FAR
// re-targets the anchor's (unchanged) N9 endpoint.
func (h *Handlers) RestoreLocalPSASessions(ctx context.Context, psaN4Addr string) error {
	refs, err := h.indexRefs(ctx, psaN4Addr)
	if err != nil {
		return err
	}
	psa, ok := h.psaByAddr(psaN4Addr)
	if !ok {
		return fmt.Errorf("ulcl restore: no local PSA configured at %s", psaN4Addr)
	}
	var failed int
	for _, ref := range refs {
		smCtx, err := h.load(ctx, ref)
		if err != nil {
			h.indexRemoveKey(ctx, psaN4Addr, ref) // stale index entry
			continue
		}
		dirty := false
		for i := range smCtx.ULCLs {
			b := &smCtx.ULCLs[i]
			if b.PSAN4Addr != psaN4Addr {
				continue
			}
			ueIP, err := netip.ParseAddr(smCtx.UEIPv4)
			if err != nil {
				failed++
				continue
			}
			ulclAddr, _ := netip.ParseAddr(b.ULCLN9Addr)
			n9Addr, _ := netip.ParseAddr(b.PSAN9Addr)
			res, err := psa.Client.EstablishLocalPSA(ctx, n4.LocalPSAParams{
				CPSEID:          b.PSACPSEID,
				SUPI:            smCtx.SUPI,
				PDUSessionID:    smCtx.PDUSessionID,
				UEIP:            ueIP,
				NetworkInstance: b.NetworkInstance,
				ULCLTEID:        b.ULCLN9TEID,
				ULCLAddr:        ulclAddr,
				// Preserve the N9 endpoint the anchor's breakout FAR
				// already targets.
				N9TEID: b.PSAN9TEID,
				N9Addr: n9Addr,
			})
			if err != nil {
				h.logger.Error("smf: local PSA session restore failed",
					"ref", ref, "psa", psaN4Addr, "rule", b.PCCRuleID, "err", err)
				failed++
				continue
			}
			b.PSAUPSEID = res.UPSEID // restarted UPF allocated a fresh UP-SEID
			dirty = true
			h.logger.Info("smf: local PSA session re-created after UPF restart",
				"ref", ref, "psa", psaN4Addr, "upSeid", res.UPSEID, "n9Teid", res.N9TEID)
		}
		if dirty {
			if err := h.persist(ctx, smCtx); err != nil {
				h.logger.Error("smf: persist sm context after PSA restore", "ref", ref, "err", err)
				failed++
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("smf: local PSA restore incomplete (%d failures)", failed)
	}
	return nil
}
