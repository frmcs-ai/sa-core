// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Per-flow ARP (TS 29.512 §5.6.2.8 "arp" → TS 23.501 §5.7.2.2): the
// mission-critical rules the PCF derives (5QI 65/67/70, TS 23.501
// Table 5.7.4-1) carry pre-emption-capable ARP that must reach the N2
// QoS profile verbatim, while rules without ARP keep the session
// default with conservative pre-emption flags.
package server

import (
	"testing"

	"github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
)

// TestFlowFromRule_ParsesARP — QosData.arp lands in the persisted
// QoSFlow (level + pre-emption flags), and its change flips same().
func TestFlowFromRule_ParsesARP(t *testing.T) {
	fiveQi := common.N5Qi(65)
	lvl := common.ArpPriorityLevel(2)
	gbr := common.BitRate("2 Mbps")
	prec := common.Uinteger(101)
	fdesc := "permit out 17 from 192.168.10.5 to any 5004"
	rule := npcf.PccRule{
		PccRuleId:  "af-mc-1-1",
		Precedence: &prec,
		FlowInfos:  &[]npcf.FlowInformation{{FlowDescription: &fdesc}},
		RefQosData: &[]string{"qd-af-mc-1-1"},
	}
	d := &npcf.SmPolicyDecision{
		QosDecs: &map[string]*npcf.QosData{
			"qd-af-mc-1-1": {
				QosId: "qd-af-mc-1-1",
				N5qi:  &fiveQi,
				GbrUl: &gbr, GbrDl: &gbr,
				Arp: &common.Arp{
					PriorityLevel: &lvl,
					PreemptCap:    common.MAYPREEMPT,
					PreemptVuln:   common.NOTPREEMPTABLE,
				},
			},
		},
	}

	f, err := flowFromRule("af-mc-1-1", &rule, d)
	if err != nil {
		t.Fatalf("flowFromRule: %v", err)
	}
	if f.FiveQI != 65 {
		t.Fatalf("FiveQI = %d, want 65 (TS 23.501 Table 5.7.4-1)", f.FiveQI)
	}
	if f.ArpLevel != 2 || !f.PreemptCap || f.PreemptVuln {
		t.Fatalf("ARP = (level %d, cap %v, vuln %v), want (2, true, false)",
			f.ArpLevel, f.PreemptCap, f.PreemptVuln)
	}

	// ARP change must be a rule change (release + re-create same QFI).
	g := f
	g.ArpLevel = 8
	if f.same(g) {
		t.Fatalf("same() must report an ARP level change")
	}
	h := f
	h.PreemptCap = false
	if f.same(h) {
		t.Fatalf("same() must report a pre-emption capability change")
	}
}

// TestFlowARP_PerFlowAndFallback — the N2 AllocationAndRetentionPriority
// (TS 38.413 §9.3.1.19) renders the per-flow ARP verbatim and falls
// back to the session level with conservative flags when the QosData
// carried none.
func TestFlowARP_PerFlowAndFallback(t *testing.T) {
	// No per-flow ARP ⇒ session level 10, shall-not-trigger / not-pre-emptable.
	got := flowARP(QoSFlow{}, 10)
	if got.PriorityLevelARP != 10 ||
		got.PreEmptionCapability != ngap.PreEmptionCapabilityShallNotTriggerPreEmption ||
		got.PreEmptionVulnerability != ngap.PreEmptionVulnerabilityNotPreEmptable {
		t.Fatalf("fallback ARP = %+v, want session level 10 with conservative flags", got)
	}

	// MC flow: level 2, MAY_PREEMPT, NOT_PREEMPTABLE (TS 23.501 §5.7.2.2).
	got = flowARP(QoSFlow{ArpLevel: 2, PreemptCap: true}, 10)
	if got.PriorityLevelARP != 2 ||
		got.PreEmptionCapability != ngap.PreEmptionCapabilityMayTriggerPreEmption ||
		got.PreEmptionVulnerability != ngap.PreEmptionVulnerabilityNotPreEmptable {
		t.Fatalf("MC ARP = %+v, want level 2 may-trigger / not-pre-emptable", got)
	}

	// Pre-emptable low-priority flow renders the vulnerability.
	got = flowARP(QoSFlow{ArpLevel: 14, PreemptVuln: true}, 10)
	if got.PriorityLevelARP != 14 ||
		got.PreEmptionCapability != ngap.PreEmptionCapabilityShallNotTriggerPreEmption ||
		got.PreEmptionVulnerability != ngap.PreEmptionVulnerabilityPreEmptable {
		t.Fatalf("vulnerable ARP = %+v, want level 14 pre-emptable", got)
	}
}
