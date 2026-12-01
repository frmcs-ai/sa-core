// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// QoS-flow binding (TS 23.503 §6.1.3.2.4) — this file maps dynamic
// PCC rules (TS 29.512 §5.6.2.6) provisioned by the PCF onto
// dedicated QoS flows of the PDU session:
//
//   - QFI allocation: 2..63 (QFI 1 is the default QoS flow), lowest
//     free value, persisted in the UDSF SM context so any replica —
//     and the recovery sweep — sees the same flow map.
//   - NAS: the QoS rules IE (TS 24.501 §9.11.4.13 — rule id, packet
//     filters projected from the SDF flow descriptions, precedence,
//     QFI) and the QoS flow descriptions IE (§9.11.4.12 — 5QI +
//     GFBR/MFBR parameters) carried in the PDU SESSION MODIFICATION
//     COMMAND under the existing T3591 supervision, or in the
//     ESTABLISHMENT ACCEPT when the initial decision already carries
//     rules.
//   - N4: per-flow PDR pairs with SDF Filter + QFI and a per-flow QER
//     (internal/n4 CreateQoSFlows / ReleaseQoSFlows).
//
// Flow release mirrors creation: a NULL pccRules map entry from the
// PCF (TS 29.512 §4.2.6.2.2) deletes the QoS rule ("delete existing
// QoS rule" operation) + flow description and removes the N4
// PDR/QER pair.
package server

import (
	"fmt"
	"strconv"
	"strings"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
)

// QoSFlow is the persisted binding of one PCC rule to one dedicated
// QoS flow — everything a peer replica (or the recovery sweep) needs
// to re-create, modify or release the flow: the QFI, the NAS-visible
// rule ingredients and the N4 resource IDs.
type QoSFlow struct {
	PCCRuleID  string   `json:"pccRuleId"`
	QFI        uint8    `json:"qfi"`
	FiveQI     int      `json:"fiveQi"`
	Precedence uint8    `json:"precedence"`
	FlowDescs  []string `json:"flowDescs"` // as provisioned by the PCF
	MbrUL      string   `json:"mbrUl,omitempty"`
	MbrDL      string   `json:"mbrDl,omitempty"`
	GbrUL      string   `json:"gbrUl,omitempty"`
	GbrDL      string   `json:"gbrDl,omitempty"`
	// Per-flow ARP from the rule's QosData "arp" (TS 29.512 §5.6.2.8
	// → TS 23.501 §5.7.2.2). ArpLevel 0 means the QosData carried no
	// ARP — the session-level (subscribed) ARP applies with the
	// conservative pre-emption flags. PreemptCap true = MAY_PREEMPT,
	// PreemptVuln true = PREEMPTABLE (both default false).
	ArpLevel    int  `json:"arpLevel,omitempty"`
	PreemptCap  bool `json:"preemptCap,omitempty"`
	PreemptVuln bool `json:"preemptVuln,omitempty"`
	// N4 resource IDs (derived deterministically from the QFI but
	// persisted so releases address exactly what was installed).
	ULPDRID uint16 `json:"ulPdrId"`
	DLPDRID uint16 `json:"dlPdrId"`
	QERID   uint32 `json:"qerId"`
}

// same reports whether the flow's rule content is unchanged (used by
// the UpdateNotify diff to skip untouched rules).
func (f QoSFlow) same(o QoSFlow) bool {
	if f.PCCRuleID != o.PCCRuleID || f.FiveQI != o.FiveQI || f.Precedence != o.Precedence ||
		f.MbrUL != o.MbrUL || f.MbrDL != o.MbrDL || f.GbrUL != o.GbrUL || f.GbrDL != o.GbrDL ||
		f.ArpLevel != o.ArpLevel || f.PreemptCap != o.PreemptCap || f.PreemptVuln != o.PreemptVuln ||
		len(f.FlowDescs) != len(o.FlowDescs) {
		return false
	}
	for i := range f.FlowDescs {
		if f.FlowDescs[i] != o.FlowDescs[i] {
			return false
		}
	}
	return true
}

// allocateQFI returns the lowest free QFI in 2..63 (TS 23.501 §5.7.1:
// QFI space per PDU session; QFI 1 is this SMF's default flow).
func allocateQFI(existing []QoSFlow) (uint8, error) {
	used := map[uint8]bool{1: true}
	for _, f := range existing {
		used[f.QFI] = true
	}
	for q := uint8(2); q <= 63; q++ {
		if !used[q] {
			return q, nil
		}
	}
	return 0, fmt.Errorf("qosflow: QFI space exhausted (63 flows)")
}

// flowIDs derives the deterministic N4 resource IDs for a QFI:
// PDR IDs 100+2q / 101+2q and QER ID = QFI (the session-AMBR QER owns
// ID 1 = n4.SessionQERID; QFIs start at 2 so they never collide).
func flowIDs(qfi uint8) (ulPDR, dlPDR uint16, qer uint32) {
	return 100 + 2*uint16(qfi), 101 + 2*uint16(qfi), uint32(qfi)
}

// flowsFromDecision projects a decision's pccRules/qosDecs onto the
// wanted flow set, preserving QFIs of rules already bound in current
// (TS 23.503 §6.1.3.2.4: a provisioned rule whose binding parameters
// match an existing flow keeps that flow). Rules whose map entry is
// NULL (removal, TS 29.512 §4.2.6.2.2) are excluded; rules carried by
// reference only (absent from this notification) stay as-is.
func flowsFromDecision(d *npcf.SmPolicyDecision, current []QoSFlow) (wanted []QoSFlow, err error) {
	byRule := map[string]QoSFlow{}
	for _, f := range current {
		byRule[f.PCCRuleID] = f
	}

	// Start from the current set minus explicit NULL removals, then
	// overlay the non-null entries of this decision.
	removed := map[string]bool{}
	if d != nil && d.PccRules != nil {
		for id, r := range *d.PccRules {
			if r == nil {
				removed[id] = true
			}
		}
	}
	for _, f := range current {
		if !removed[f.PCCRuleID] {
			wanted = append(wanted, f)
		}
	}

	if d == nil || d.PccRules == nil {
		return wanted, nil
	}
	for id, rule := range *d.PccRules {
		if rule == nil {
			continue // removal — already excluded
		}
		// Routing-only rule (TS 29.512 §4.2.6.2.12): "refTcData"
		// without "refQosData" steers the traffic (ULCL insertion,
		// ulcl.go) without binding a dedicated QoS flow — nothing is
		// signalled to the UE (TS 23.501 §5.6.4.2: the UL CL is
		// invisible to the UE). Rules carrying refQosData keep the
		// legacy flow binding regardless of routing.
		if rule.RefTcData != nil && (rule.RefQosData == nil || len(*rule.RefQosData) == 0) {
			continue
		}
		nf, err := flowFromRule(id, rule, d)
		if err != nil {
			return nil, err
		}
		if old, ok := byRule[id]; ok {
			// Existing binding keeps its QFI + N4 IDs.
			nf.QFI, nf.ULPDRID, nf.DLPDRID, nf.QERID = old.QFI, old.ULPDRID, old.DLPDRID, old.QERID
			// Replace in place.
			for i := range wanted {
				if wanted[i].PCCRuleID == id {
					wanted[i] = nf
				}
			}
			continue
		}
		qfi, err := allocateQFI(wanted)
		if err != nil {
			return nil, err
		}
		nf.QFI = qfi
		nf.ULPDRID, nf.DLPDRID, nf.QERID = flowIDs(qfi)
		wanted = append(wanted, nf)
	}
	return wanted, nil
}

// flowFromRule builds the QoSFlow ingredients from one PCC rule + its
// referenced QosData (TS 29.512 §5.6.2.6 "refQosData" → §5.6.2.8).
func flowFromRule(id string, rule *npcf.PccRule, d *npcf.SmPolicyDecision) (QoSFlow, error) {
	f := QoSFlow{PCCRuleID: id, FiveQI: 9, Precedence: 254}
	if rule.Precedence != nil {
		p := int(*rule.Precedence)
		if p > 254 {
			p = 254
		}
		// NAS QoS rule precedence value 80 is reserved (TS 24.501
		// Table 9.11.4.13.1); shift a PCC precedence of 80 to 81.
		if p == 80 {
			p = 81
		}
		f.Precedence = uint8(p)
	}
	if rule.FlowInfos != nil {
		for _, fi := range *rule.FlowInfos {
			if fi.FlowDescription != nil && *fi.FlowDescription != "" {
				f.FlowDescs = append(f.FlowDescs, *fi.FlowDescription)
			}
		}
	}
	if len(f.FlowDescs) == 0 {
		return f, fmt.Errorf("qosflow: PCC rule %s carries no flow descriptions", id)
	}
	if rule.RefQosData != nil && len(*rule.RefQosData) > 0 && d.QosDecs != nil {
		if qd := (*d.QosDecs)[(*rule.RefQosData)[0]]; qd != nil {
			if qd.N5qi != nil {
				f.FiveQI = int(*qd.N5qi)
			}
			if qd.MaxbrUl != nil {
				f.MbrUL = string(*qd.MaxbrUl)
			}
			if qd.MaxbrDl != nil {
				f.MbrDL = string(*qd.MaxbrDl)
			}
			if qd.GbrUl != nil {
				f.GbrUL = string(*qd.GbrUl)
			}
			if qd.GbrDl != nil {
				f.GbrDL = string(*qd.GbrDl)
			}
			// ARP (TS 29.512 §5.6.2.8 "arp" → TS 23.501 §5.7.2.2):
			// priority level 1..15 (1 highest) plus the pre-emption
			// capability/vulnerability the N2 QoS profile carries
			// verbatim. Absent ⇒ ArpLevel stays 0 and the session
			// default applies.
			if qd.Arp != nil {
				if qd.Arp.PriorityLevel != nil {
					f.ArpLevel = int(*qd.Arp.PriorityLevel)
				}
				f.PreemptCap = qd.Arp.PreemptCap == common.MAYPREEMPT
				f.PreemptVuln = qd.Arp.PreemptVuln == common.PREEMPTABLE
			}
		}
	}
	return f, nil
}

// diffFlows splits wanted-vs-current into the create / release /
// replace sets. A rule present in both with changed content is
// released and re-created under the SAME QFI (remove+create at both
// NAS and N4 level — the primitives compose; no separate modify path).
func diffFlows(current, wanted []QoSFlow) (creates, releases []QoSFlow) {
	curBy := map[string]QoSFlow{}
	for _, f := range current {
		curBy[f.PCCRuleID] = f
	}
	wantBy := map[string]QoSFlow{}
	for _, f := range wanted {
		wantBy[f.PCCRuleID] = f
	}
	for _, f := range current {
		w, ok := wantBy[f.PCCRuleID]
		if !ok {
			releases = append(releases, f)
			continue
		}
		if !f.same(w) {
			releases = append(releases, f)
			creates = append(creates, w)
		}
	}
	for _, w := range wanted {
		if _, ok := curBy[w.PCCRuleID]; !ok {
			creates = append(creates, w)
		}
	}
	return creates, releases
}

// n2FlowLists projects a create/release change set onto the two lists
// of the PDU Session Resource Modify Request Transfer (TS 38.413
// §9.3.4.3). A rule replaced under the same QFI sits in both diff
// sets (diffFlows: release + re-create); on N2 it must ride the QoS
// Flow Add or Modify Request List ONLY — §8.2.3.2 has the NG-RAN
// "overwrite the content of the full QoS Flow Add or Modify Request
// Item" for an existing QFI, and §8.2.3.4 makes the same QFI in both
// lists a per-flow failure.
func n2FlowLists(creates, releases []QoSFlow) (adds, rels []QoSFlow) {
	added := map[uint8]bool{}
	for _, f := range creates {
		added[f.QFI] = true
	}
	adds = creates
	for _, f := range releases {
		if !added[f.QFI] {
			rels = append(rels, f)
		}
	}
	return adds, rels
}

// n4FlowParams renders the flow for the N4 client, splitting the
// provisioned flow descriptions into the per-direction filter lists
// the UPF classifier matches literally (see n4.QoSFlowParams).
func n4FlowParams(f QoSFlow) n4.QoSFlowParams {
	ul, dl := directionalDescs(f.FlowDescs)
	return n4.QoSFlowParams{
		QFI:         f.QFI,
		ULPDRID:     f.ULPDRID,
		DLPDRID:     f.DLPDRID,
		QERID:       f.QERID,
		Precedence:  uint32(f.Precedence),
		ULFlowDescs: ul,
		DLFlowDescs: dl,
		MBRULKbps:   kbpsFromBitRate(f.MbrUL),
		MBRDLKbps:   kbpsFromBitRate(f.MbrDL),
		GBRULKbps:   kbpsFromBitRate(f.GbrUL),
		GBRDLKbps:   kbpsFromBitRate(f.GbrDL),
	}
}

// --- IPFilterRule flow descriptions (TS 29.514 §5.6.2.8 fDescs /
// TS 29.512 §5.6.2.14 flowDescription) ---

// flowDesc is a parsed IPFilterRule-style flow description:
// "permit out|in <proto|ip> from <addr[/len]> [port[-port]] to
// <addr[/len]> [port[-port]]".
type flowDesc struct {
	Out                  bool // "out" = downlink (network → UE)
	Proto                int  // -1 = any ("ip")
	SrcAddr, DstAddr     string
	SrcPortLo, SrcPortHi int
	DstPortLo, DstPortHi int
}

// parseFlowDesc parses one flow description. Address "any" or
// "assigned" parses to "".
func parseFlowDesc(s string) (flowDesc, error) {
	fd := flowDesc{Proto: -1, SrcPortHi: 65535, DstPortHi: 65535}
	tok := strings.Fields(s)
	if len(tok) < 6 {
		return fd, fmt.Errorf("qosflow: flow description too short: %q", s)
	}
	if tok[0] != "permit" {
		return fd, fmt.Errorf("qosflow: unsupported action %q", tok[0])
	}
	switch tok[1] {
	case "out":
		fd.Out = true
	case "in":
		fd.Out = false
	default:
		return fd, fmt.Errorf("qosflow: bad direction %q", tok[1])
	}
	if tok[2] != "ip" {
		p, err := strconv.Atoi(tok[2])
		if err != nil || p < 0 || p > 255 {
			return fd, fmt.Errorf("qosflow: bad protocol %q", tok[2])
		}
		fd.Proto = p
	}
	if tok[3] != "from" {
		return fd, fmt.Errorf("qosflow: expected 'from', got %q", tok[3])
	}
	i := 4
	fd.SrcAddr = normalizeAddr(tok[i])
	i++
	if i < len(tok) && tok[i] != "to" {
		var err error
		fd.SrcPortLo, fd.SrcPortHi, err = parsePortRange(tok[i])
		if err != nil {
			return fd, err
		}
		i++
	}
	if i >= len(tok) || tok[i] != "to" {
		return fd, fmt.Errorf("qosflow: expected 'to' in %q", s)
	}
	i++
	if i >= len(tok) {
		return fd, fmt.Errorf("qosflow: missing destination in %q", s)
	}
	fd.DstAddr = normalizeAddr(tok[i])
	i++
	if i < len(tok) {
		var err error
		fd.DstPortLo, fd.DstPortHi, err = parsePortRange(tok[i])
		if err != nil {
			return fd, err
		}
	}
	return fd, nil
}

func normalizeAddr(s string) string {
	if s == "any" || s == "assigned" {
		return ""
	}
	return s
}

func parsePortRange(s string) (lo, hi int, err error) {
	if idx := strings.Index(s, "-"); idx >= 0 {
		lo, err = strconv.Atoi(s[:idx])
		if err != nil {
			return 0, 0, fmt.Errorf("qosflow: bad port range %q", s)
		}
		hi, err = strconv.Atoi(s[idx+1:])
		if err != nil {
			return 0, 0, fmt.Errorf("qosflow: bad port range %q", s)
		}
		return lo, hi, nil
	}
	p, err := strconv.Atoi(s)
	if err != nil {
		return 0, 0, fmt.Errorf("qosflow: bad port %q", s)
	}
	return p, p, nil
}

// render re-emits the description in canonical IPFilterRule form.
func (fd flowDesc) render() string {
	dir := "in"
	if fd.Out {
		dir = "out"
	}
	proto := "ip"
	if fd.Proto >= 0 {
		proto = strconv.Itoa(fd.Proto)
	}
	addr := func(a string) string {
		if a == "" {
			return "any"
		}
		return a
	}
	port := func(lo, hi int) string {
		if lo == 0 && hi == 65535 {
			return ""
		}
		if lo == hi {
			return " " + strconv.Itoa(lo)
		}
		return fmt.Sprintf(" %d-%d", lo, hi)
	}
	return fmt.Sprintf("permit %s %s from %s%s to %s%s",
		dir, proto, addr(fd.SrcAddr), port(fd.SrcPortLo, fd.SrcPortHi),
		addr(fd.DstAddr), port(fd.DstPortLo, fd.DstPortHi))
}

// swapped mirrors the description into the opposite direction
// (src/dst addresses AND ports exchanged) — used to derive the UL
// filter when the PCF only provisioned the DL description (and vice
// versa), because the UPF classifier matches each direction's literal
// packet 5-tuple.
func (fd flowDesc) swapped() flowDesc {
	out := fd
	out.Out = !fd.Out
	out.SrcAddr, out.DstAddr = fd.DstAddr, fd.SrcAddr
	out.SrcPortLo, out.SrcPortHi = fd.DstPortLo, fd.DstPortHi
	out.DstPortLo, out.DstPortHi = fd.SrcPortLo, fd.SrcPortHi
	return out
}

// directionalDescs splits the rule's flow descriptions into the UL
// and DL filter lists for the N4 PDR pair. A direction with no
// provisioned description gets the swap of the other direction's, so
// both PDRs always carry a filter.
func directionalDescs(descs []string) (ul, dl []string) {
	var parsed []flowDesc
	for _, s := range descs {
		fd, err := parseFlowDesc(s)
		if err != nil {
			continue // unparseable — skip; NAS still carries it verbatim
		}
		parsed = append(parsed, fd)
	}
	for _, fd := range parsed {
		if fd.Out {
			dl = append(dl, fd.render())
		} else {
			ul = append(ul, fd.render())
		}
	}
	if len(ul) == 0 {
		for _, fd := range parsed {
			if fd.Out {
				ul = append(ul, fd.swapped().render())
			}
		}
	}
	if len(dl) == 0 {
		for _, fd := range parsed {
			if !fd.Out {
				dl = append(dl, fd.swapped().render())
			}
		}
	}
	return ul, dl
}

// --- NAS encodings ---

// Packet filter component type identifiers — TS 24.501
// Table 9.11.4.13.1.
const (
	pfcMatchAll         = 0x01
	pfcIPv4Remote       = 0x10
	pfcProtocolID       = 0x30
	pfcSingleLocalPort  = 0x40
	pfcLocalPortRange   = 0x41
	pfcSingleRemotePort = 0x50
	pfcRemotePortRange  = 0x51
)

// QoS rule operation codes — TS 24.501 Table 9.11.4.13.1 (bits 8..6
// of the rule's first content octet).
const (
	ruleOpCreate = 0b001
	ruleOpDelete = 0b010
)

// Packet filter directions — TS 24.501 Table 9.11.4.13.1 (bits 6..5
// of the filter's first octet).
const (
	pfDirDownlink      = 0b01
	pfDirUplink        = 0b10
	pfDirBidirectional = 0b11
)

// packetFilterComponents encodes the packet filter contents for one
// flow description per TS 24.501 Table 9.11.4.13.1: protocol id,
// IPv4 remote address(+mask), and remote/local ports. "Remote" is the
// network side, "local" the UE side (the table: "the term local
// refers to the UE and the term remote refers to an external network
// entity") — for an "out" (DL) description the remote is the "from"
// side; for an "in" (UL) description the remote is the "to" side.
func packetFilterComponents(fd flowDesc) []byte {
	var out []byte
	remoteAddr, remoteLo, remoteHi := fd.SrcAddr, fd.SrcPortLo, fd.SrcPortHi
	localLo, localHi := fd.DstPortLo, fd.DstPortHi
	if !fd.Out { // UL: from = local (UE), to = remote
		remoteAddr, remoteLo, remoteHi = fd.DstAddr, fd.DstPortLo, fd.DstPortHi
		localLo, localHi = fd.SrcPortLo, fd.SrcPortHi
	}
	if fd.Proto >= 0 {
		out = append(out, pfcProtocolID, byte(fd.Proto))
	}
	if remoteAddr != "" {
		if ip, mask, ok := ipv4AndMask(remoteAddr); ok {
			out = append(out, pfcIPv4Remote)
			out = append(out, ip[:]...)
			out = append(out, mask[:]...)
		}
	}
	out = appendPortComponent(out, pfcSingleRemotePort, pfcRemotePortRange, remoteLo, remoteHi)
	out = appendPortComponent(out, pfcSingleLocalPort, pfcLocalPortRange, localLo, localHi)
	if len(out) == 0 {
		out = append(out, pfcMatchAll) // no components — match-all
	}
	return out
}

func appendPortComponent(out []byte, singleType, rangeType byte, lo, hi int) []byte {
	switch {
	case lo == 0 && hi == 65535:
		return out // unrestricted
	case lo == hi:
		return append(out, singleType, byte(lo>>8), byte(lo))
	default:
		return append(out, rangeType, byte(lo>>8), byte(lo), byte(hi>>8), byte(hi))
	}
}

// ipv4AndMask parses "a.b.c.d" or "a.b.c.d/len" into the address +
// mask pair of the IPv4 remote address component.
func ipv4AndMask(s string) (ip, mask [4]byte, ok bool) {
	prefix := 32
	if idx := strings.Index(s, "/"); idx >= 0 {
		p, err := strconv.Atoi(s[idx+1:])
		if err != nil || p < 0 || p > 32 {
			return ip, mask, false
		}
		prefix, s = p, s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return ip, mask, false
	}
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return ip, mask, false
		}
		ip[i] = byte(v)
	}
	m := ^uint32(0) << (32 - prefix)
	if prefix == 0 {
		m = 0
	}
	mask = [4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)}
	return ip, mask, true
}

// encodeQoSRuleCreate renders one "create new QoS rule" entry of the
// QoS rules IE (TS 24.501 §9.11.4.13, figures 9.11.4.13.2 +
// 9.11.4.13.4): QRI, 2-octet length, op|DQR|filter-count octet, the
// packet filter list, the rule precedence and the QFI octet.
func encodeQoSRuleCreate(qri, qfi, precedence uint8, dqr bool, descs []string) []byte {
	var filters []byte
	n := 0
	for _, s := range descs {
		fd, err := parseFlowDesc(s)
		if err != nil {
			continue
		}
		dir := byte(pfDirUplink)
		if fd.Out {
			dir = pfDirDownlink
		}
		contents := packetFilterComponents(fd)
		n++
		// Filter octet: spare(2) | direction(2) | identifier(4).
		filters = append(filters, dir<<4|byte(n&0x0F), byte(len(contents)))
		filters = append(filters, contents...)
		if n == 15 {
			break // 4-bit filter count (Table 9.11.4.13.1: ≤ 15)
		}
	}
	if n == 0 {
		// No parseable description — match-all bidirectional filter.
		n = 1
		filters = []byte{pfDirBidirectional<<4 | 1, 1, pfcMatchAll}
	}
	dqrBit := byte(0)
	if dqr {
		dqrBit = 1
	}
	body := []byte{ruleOpCreate<<5 | dqrBit<<4 | byte(n&0x0F)}
	body = append(body, filters...)
	body = append(body, precedence, qfi&0x3F)
	out := []byte{qri, byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

// encodeQoSRuleDelete renders a "delete existing QoS rule" entry
// (TS 24.501 §9.11.4.13, Table 9.11.4.13.1: "For the 'delete existing
// QoS rule' operation, the length of QoS rule field is set to one" —
// no filters, no precedence, no QFI).
func encodeQoSRuleDelete(qri uint8) []byte {
	return []byte{qri, 0, 1, ruleOpDelete << 5}
}

// encodeFlowDescCreate renders one "create new QoS flow description"
// entry of the QoS flow descriptions IE (TS 24.501 §9.11.4.12,
// figure 9.11.4.12.2): QFI octet, operation octet, E|param-count
// octet, then the 5QI / GFBR / MFBR parameters (unit + 2-octet value,
// same unit ladder as the Session-AMBR).
func encodeFlowDescCreate(qfi uint8, fiveQI int, gbrUL, gbrDL, mbrUL, mbrDL string) ([]byte, error) {
	var params []byte
	n := 0
	add := func(id byte, contents []byte) {
		params = append(params, id, byte(len(contents)))
		params = append(params, contents...)
		n++
	}
	add(0x01, []byte{byte(fiveQI)}) // 5QI — parameter id 01H
	for _, p := range []struct {
		id byte
		br string
	}{
		{0x02, gbrUL}, {0x03, gbrDL}, // GFBR uplink / downlink
		{0x04, mbrUL}, {0x05, mbrDL}, // MFBR uplink / downlink
	} {
		if p.br == "" {
			continue
		}
		unit, val, err := nasAMBR(p.br)
		if err != nil {
			return nil, err
		}
		add(p.id, []byte{unit, byte(val >> 8), byte(val)})
	}
	out := []byte{
		qfi & 0x3F,
		0b001 << 5,          // operation: create new QoS flow description
		1<<6 | byte(n&0x3F), // E=1 (parameters list included) | count
	}
	return append(out, params...), nil
}

// encodeFlowDescDelete renders a "delete existing QoS flow
// description" entry (§9.11.4.12: E=0, zero parameters).
func encodeFlowDescDelete(qfi uint8) []byte {
	return []byte{qfi & 0x3F, 0b010 << 5, 0}
}

// nasQoSRuleOps renders the QoS rules IE value + QoS flow
// descriptions IE value for a create/release change set. The QRI of a
// dedicated flow is its QFI (1:1 — the default rule owns QRI/QFI 1).
func nasQoSRuleOps(creates, releases []QoSFlow) (rules, flowDescs []byte, err error) {
	// Deletes first: a replaced rule (same QRI in both sets) must be
	// removed before the re-create lands (the UE processes rule
	// operations sequentially, TS 24.501 §6.3.2.3).
	for _, f := range releases {
		rules = append(rules, encodeQoSRuleDelete(f.QFI)...)
		flowDescs = append(flowDescs, encodeFlowDescDelete(f.QFI)...)
	}
	for _, f := range creates {
		rules = append(rules, encodeQoSRuleCreate(f.QFI, f.QFI, f.Precedence, false, f.FlowDescs)...)
		fdesc, err := encodeFlowDescCreate(f.QFI, f.FiveQI, f.GbrUL, f.GbrDL, f.MbrUL, f.MbrDL)
		if err != nil {
			return nil, nil, err
		}
		flowDescs = append(flowDescs, fdesc...)
	}
	return rules, flowDescs, nil
}
