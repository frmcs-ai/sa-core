// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Mission-critical invocation (TS 29.514 §4.2.2.19 MCPTT / §4.2.2.20
// MCVideo): an app session carrying "mcpttId"/"mcVideoId" derives PCC
// rules on the mission-critical 5QIs of TS 23.501 Table 5.7.4-1 —
// AUDIO → 65 (GBR MC PTT voice), VIDEO → 67 (GBR MC video), other →
// 70 (non-GBR MC data) — with a pre-emption-capable, non-pre-emptable
// ARP (§5.7.2.2) whose priority level derives from "resPrio"
// (§5.6.3.4: PRIO_1 lowest … PRIO_16 highest → ARP 17−n in 1..15,
// absent ⇒ level 8).
package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/server"
)

// postMCAppSession creates an MC app session. mcptt/mcVideo select the
// invocation clause; resPrio is optional; comps maps medCompN → media
// type ("" = no medType, the MC-data shape).
func postMCAppSession(t *testing.T, h http.Handler, mcptt, mcVideo, mcData, resPrio string,
	comps map[int]string) string {
	t.Helper()
	s := common.Supi(testSUPI)
	dnn := testDNN
	sd := testSD
	med := map[string]pa.MediaComponent{}
	for n, mt := range comps {
		fDescs := []string{testDLDesc, testULDesc}
		bw := common.BitRate("2 Mbps")
		sub := pa.MediaSubComponent{FNum: 1, FDescs: &fDescs}
		mc := pa.MediaComponent{
			MedCompN:    n,
			MedSubComps: &map[string]pa.MediaSubComponent{"1": sub},
			MarBwUl:     &bw, MarBwDl: &bw,
		}
		if mt != "" {
			m := pa.MediaType(mt)
			mc.MedType = &m
		}
		med[string(rune('0'+n))] = mc
	}
	req := &pa.AppSessionContextReqData{
		NotifUri:      "http://af.test/cb",
		Supi:          &s,
		Dnn:           &dnn,
		SliceInfo:     &common.Snssai{Sst: 1, Sd: &sd},
		MedComponents: &med,
	}
	if mcptt != "" {
		req.McpttId = &mcptt
	}
	if mcVideo != "" {
		req.McVideoId = &mcVideo
	}
	if mcData != "" {
		req.McDataId = &mcData
	}
	if resPrio != "" {
		rp := pa.ReservPriority(resPrio)
		req.ResPrio = &rp
	}
	raw, _ := json.Marshal(pa.AppSessionContext{AscReqData: req})
	httpReq := httptest.NewRequest(http.MethodPost, "/app-sessions", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("MC app-session create status %d (body %s)", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	return loc[strings.LastIndex(loc, "/")+1:]
}

func decodeNotifyDecision(t *testing.T, body []byte) *npcf.SmPolicyDecision {
	t.Helper()
	var notif struct {
		SmPolicyDecision *npcf.SmPolicyDecision `json:"smPolicyDecision"`
	}
	if err := json.Unmarshal(body, &notif); err != nil {
		t.Fatalf("decode notify: %v", err)
	}
	if notif.SmPolicyDecision == nil {
		t.Fatalf("notify carries no smPolicyDecision: %s", body)
	}
	return notif.SmPolicyDecision
}

func ruleQos(t *testing.T, d *npcf.SmPolicyDecision, ruleID string) *npcf.QosData {
	t.Helper()
	if d.PccRules == nil {
		t.Fatalf("decision has no pccRules")
	}
	rule := (*d.PccRules)[ruleID]
	if rule == nil {
		t.Fatalf("pccRules missing %q", ruleID)
	}
	if rule.RefQosData == nil || len(*rule.RefQosData) != 1 || d.QosDecs == nil {
		t.Fatalf("rule %q carries no refQosData/qosDecs", ruleID)
	}
	qd := (*d.QosDecs)[(*rule.RefQosData)[0]]
	if qd == nil {
		t.Fatalf("qosDecs missing %q", (*rule.RefQosData)[0])
	}
	return qd
}

// TestPccRules_MCPTTDerivation — MCPTT session with resPrio: AUDIO →
// 5QI 65 GBR, no-medType component → 5QI 70 non-GBR, both with ARP
// level 2 (PRIO_15 → 17−15) MAY_PREEMPT / NOT_PREEMPTABLE.
func TestPccRules_MCPTTDerivation(t *testing.T) {
	stub := newSMFStub()
	defer stub.srv.Close()

	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil).
		WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{}))
	smRouter, paRouter := server.Router(h), server.PolicyAuthRouter(h)

	createBoundSMPolicy(t, smRouter, stub.srv.URL+"/callbacks/sm-policy/ref1")

	id := postMCAppSession(t, paRouter, "mcptt-id-rec-4711", "", "", "PRIO_15",
		map[int]string{1: "AUDIO", 2: ""})
	if calls := stub.calls(); len(calls) != 1 {
		t.Fatalf("MC app-session: %d notifies, want 1", len(calls))
	}
	d := decodeNotifyDecision(t, stub.bodies[0])

	// AUDIO component → MC PTT voice (5QI 65, GBR — Table 5.7.4-1).
	qd := ruleQos(t, d, "af-"+id+"-1-1")
	if qd.N5qi == nil || int(*qd.N5qi) != 65 {
		t.Fatalf("MCPTT AUDIO 5QI = %v, want 65 (TS 23.501 Table 5.7.4-1)", qd.N5qi)
	}
	if qd.GbrUl == nil || qd.GbrDl == nil {
		t.Fatalf("5QI 65 is GBR — QosData must carry gbrUl/gbrDl: %+v", qd)
	}
	if qd.Arp == nil || qd.Arp.PriorityLevel == nil {
		t.Fatalf("MC QosData must carry arp with priorityLevel: %+v", qd)
	}
	if *qd.Arp.PriorityLevel != 2 {
		t.Fatalf("ARP level = %d, want 2 (PRIO_15 → 17−15, TS 23.501 §5.7.2.2)", *qd.Arp.PriorityLevel)
	}
	if qd.Arp.PreemptCap != common.MAYPREEMPT || qd.Arp.PreemptVuln != common.NOTPREEMPTABLE {
		t.Fatalf("ARP pre-emption = %s/%s, want MAY_PREEMPT/NOT_PREEMPTABLE (§5.7.2.2)",
			qd.Arp.PreemptCap, qd.Arp.PreemptVuln)
	}

	// No-medType component → MC data (5QI 70, non-GBR).
	qd2 := ruleQos(t, d, "af-"+id+"-2-1")
	if qd2.N5qi == nil || int(*qd2.N5qi) != 70 {
		t.Fatalf("MC data 5QI = %v, want 70", qd2.N5qi)
	}
	if qd2.GbrUl != nil || qd2.GbrDl != nil {
		t.Fatalf("5QI 70 is non-GBR — QosData must carry no gbrUl/gbrDl: %+v", qd2)
	}
	if qd2.MaxbrUl == nil {
		t.Fatalf("MC data keeps the requested MBR: %+v", qd2)
	}

	// Wire pin: spec-exact attribute names (TS 29.512 §5.6.2.8).
	for _, want := range []string{`"arp"`, `"priorityLevel"`, `"preemptCap":"MAY_PREEMPT"`,
		`"preemptVuln":"NOT_PREEMPTABLE"`, `"5qi":65`, `"5qi":70`} {
		if !bytes.Contains(stub.bodies[0], []byte(want)) {
			t.Fatalf("notify body missing %s: %s", want, stub.bodies[0])
		}
	}
}

// TestPccRules_MCVideoDerivation — MCVideo session without resPrio:
// VIDEO → 5QI 67 GBR with the default MC ARP level 8 (bottom of the
// §5.7.2.2 operator-authorized 1–8 band).
func TestPccRules_MCVideoDerivation(t *testing.T) {
	stub := newSMFStub()
	defer stub.srv.Close()

	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil).
		WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{}))
	smRouter, paRouter := server.Router(h), server.PolicyAuthRouter(h)

	createBoundSMPolicy(t, smRouter, stub.srv.URL+"/callbacks/sm-policy/ref1")

	id := postMCAppSession(t, paRouter, "", "mcvideo-id-cctv-12", "", "",
		map[int]string{1: "VIDEO"})
	if calls := stub.calls(); len(calls) != 1 {
		t.Fatalf("MCVideo app-session: %d notifies, want 1", len(calls))
	}
	d := decodeNotifyDecision(t, stub.bodies[0])

	qd := ruleQos(t, d, "af-"+id+"-1-1")
	if qd.N5qi == nil || int(*qd.N5qi) != 67 {
		t.Fatalf("MCVideo VIDEO 5QI = %v, want 67 (TS 23.501 Table 5.7.4-1)", qd.N5qi)
	}
	if qd.Arp == nil || qd.Arp.PriorityLevel == nil || *qd.Arp.PriorityLevel != 8 {
		t.Fatalf("default MC ARP = %+v, want level 8 (no resPrio)", qd.Arp)
	}
}

// TestPccRules_MCDataDerivation — an MCData session (mcDataId, TS
// 23.282) with a DATA component derives 5QI 70 (non-GBR MC data) with
// the pre-emption-capable MC ARP.
func TestPccRules_MCDataDerivation(t *testing.T) {
	stub := newSMFStub()
	defer stub.srv.Close()

	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil).
		WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{}))
	smRouter, paRouter := server.Router(h), server.PolicyAuthRouter(h)

	createBoundSMPolicy(t, smRouter, stub.srv.URL+"/callbacks/sm-policy/ref1")

	id := postMCAppSession(t, paRouter, "", "", "mcdata-id-pis-7", "PRIO_12",
		map[int]string{1: "DATA"})
	if calls := stub.calls(); len(calls) != 1 {
		t.Fatalf("MCData app-session: %d notifies, want 1", len(calls))
	}
	d := decodeNotifyDecision(t, stub.bodies[0])

	qd := ruleQos(t, d, "af-"+id+"-1-1")
	if qd.N5qi == nil || int(*qd.N5qi) != 70 {
		t.Fatalf("MCData 5QI = %v, want 70 (TS 23.501 Table 5.7.4-1)", qd.N5qi)
	}
	if qd.GbrUl != nil || qd.GbrDl != nil {
		t.Fatalf("5QI 70 is non-GBR: %+v", qd)
	}
	if qd.Arp == nil || qd.Arp.PriorityLevel == nil || *qd.Arp.PriorityLevel != 5 {
		t.Fatalf("MCData ARP = %+v, want level 5 (PRIO_12 → 17−12)", qd.Arp)
	}
	if qd.Arp.PreemptCap != common.MAYPREEMPT {
		t.Fatalf("MCData ARP must be pre-emption capable: %+v", qd.Arp)
	}
}
