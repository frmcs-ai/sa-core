// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Dynamic PCC rule derivation (TS 29.512 §5.6.2.6): AF media
// components with flow descriptions become pccRules + qosDecs in the
// SmPolicyDecision, UpdateNotify carries them (with the exact JSON
// shape the SMF binds on), and app-session deletion removes them via
// NULL map entries (TS 29.512 §4.2.6.2.2).
package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/policy"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/server"
)

const (
	testDLDesc = "permit out 17 from 192.168.10.5 to any 5004"
	testULDesc = "permit in 17 from any to 192.168.10.5 5004"
)

// postAppSessionWithFlows creates an app session carrying one VIDEO
// media component whose subcomponent holds UL+DL flow descriptions
// (TS 29.514 §5.6.2.8 "fDescs"). Returns the appSessionId (Location).
func postAppSessionWithFlows(t *testing.T, h http.Handler, supi, dnn string, marBw string) string {
	t.Helper()
	s := common.Supi(supi)
	sd := testSD
	medType := pa.MediaType("VIDEO")
	bw := common.BitRate(marBw)
	fDescs := []string{testDLDesc, testULDesc}
	sub := pa.MediaSubComponent{FNum: 1, FDescs: &fDescs}
	mc := pa.MediaComponent{
		MedCompN:    1,
		MedType:     &medType,
		MarBwUl:     &bw,
		MarBwDl:     &bw,
		MedSubComps: &map[string]pa.MediaSubComponent{"1": sub},
	}
	req := &pa.AppSessionContextReqData{
		NotifUri:      "http://af.test/cb",
		Supi:          &s,
		Dnn:           &dnn,
		SliceInfo:     &common.Snssai{Sst: 1, Sd: &sd},
		MedComponents: &map[string]pa.MediaComponent{"1": mc},
	}
	raw, _ := json.Marshal(pa.AppSessionContext{AscReqData: req})
	httpReq := httptest.NewRequest(http.MethodPost, "/app-sessions", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("app-session create status %d (body %s)", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	return loc[strings.LastIndex(loc, "/")+1:]
}

func deleteAppSession(t *testing.T, h http.Handler, id string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/app-sessions/"+id+"/delete", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("app-session delete status %d", rec.Code)
	}
}

// TestPccRules_AFMediaComponentDerivation proves the media-component →
// PCC-rule projection end to end: the bound app session's flow
// descriptions surface as one PCC rule + one QosData in the
// UpdateNotify body (pinned JSON attributes per TS 29.512 §5.6.2.6 /
// §5.6.2.8 / §5.6.2.14), and app-session deletion notifies the
// removal as NULL map entries (§4.2.6.2.2).
func TestPccRules_AFMediaComponentDerivation(t *testing.T) {
	stub := newSMFStub()
	defer stub.srv.Close()

	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil).
		WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{}))
	smRouter, paRouter := server.Router(h), server.PolicyAuthRouter(h)

	createBoundSMPolicy(t, smRouter, stub.srv.URL+"/callbacks/sm-policy/ref1")

	id := postAppSessionWithFlows(t, paRouter, testSUPI, testDNN, "20 Mbps")
	calls := stub.calls()
	if len(calls) != 1 {
		t.Fatalf("app-session with flows: %d notifies, want 1 (%v)", len(calls), calls)
	}

	// --- UpdateNotify body pin (the shape the SMF binds on) ---
	var notif struct {
		SmPolicyDecision *npcf.SmPolicyDecision `json:"smPolicyDecision"`
	}
	if err := json.Unmarshal(stub.bodies[0], &notif); err != nil {
		t.Fatalf("decode notify: %v", err)
	}
	d := notif.SmPolicyDecision
	if d == nil || d.PccRules == nil || d.QosDecs == nil {
		t.Fatalf("decision must carry pccRules + qosDecs: %s", stub.bodies[0])
	}
	ruleID := "af-" + id + "-1-1"
	rule := (*d.PccRules)[ruleID]
	if rule == nil {
		t.Fatalf("pccRules missing %q: %s", ruleID, stub.bodies[0])
	}
	if rule.PccRuleId != ruleID {
		t.Fatalf("pccRuleId = %q, want %q", rule.PccRuleId, ruleID)
	}
	if rule.Precedence == nil || int(*rule.Precedence) != 101 {
		t.Fatalf("precedence = %v, want 101", rule.Precedence)
	}
	if rule.FlowInfos == nil || len(*rule.FlowInfos) != 2 {
		t.Fatalf("flowInfos = %v, want the 2 fDescs", rule.FlowInfos)
	}
	if got := *(*rule.FlowInfos)[0].FlowDescription; got != testDLDesc {
		t.Fatalf("flowDescription[0] = %q, want %q", got, testDLDesc)
	}
	if rule.RefQosData == nil || len(*rule.RefQosData) != 1 || (*rule.RefQosData)[0] != "qd-"+ruleID {
		t.Fatalf("refQosData = %v, want [qd-%s]", rule.RefQosData, ruleID)
	}
	qd := (*d.QosDecs)["qd-"+ruleID]
	if qd == nil {
		t.Fatalf("qosDecs missing qd-%s", ruleID)
	}
	if qd.N5qi == nil || int(*qd.N5qi) != 2 {
		t.Fatalf("VIDEO must map to 5QI 2 (GBR conversational video); got %v", qd.N5qi)
	}
	if qd.MaxbrUl == nil || string(*qd.MaxbrUl) != "20 Mbps" || qd.MaxbrDl == nil || string(*qd.MaxbrDl) != "20 Mbps" {
		t.Fatalf("maxbr = %v/%v, want 20 Mbps both ways", qd.MaxbrUl, qd.MaxbrDl)
	}
	if qd.GbrUl == nil || string(*qd.GbrUl) != "20 Mbps" {
		t.Fatalf("GBR 5QI must carry gbrUl; got %v", qd.GbrUl)
	}

	// Raw-JSON attribute-name pin (spec-exact wire names).
	for _, want := range []string{`"pccRules"`, `"qosDecs"`, `"pccRuleId"`, `"precedence"`, `"flowInfos"`,
		`"flowDescription"`, `"refQosData"`, `"qosId"`, `"5qi"`, `"maxbrUl"`, `"gbrDl"`} {
		if !bytes.Contains(stub.bodies[0], []byte(want)) {
			t.Fatalf("notify body missing attribute %s: %s", want, stub.bodies[0])
		}
	}

	// The persisted association carries the same live rules.
	dec := storedDecision(t, mem, testSUPI+"-5")
	if dec.PccRules == nil || (*dec.PccRules)[ruleID] == nil {
		t.Fatalf("association decision must persist the PCC rule")
	}

	// --- removal: app-session delete → NULL map entries ---
	deleteAppSession(t, paRouter, id)
	calls = stub.calls()
	if len(calls) != 2 {
		t.Fatalf("app-session delete: %d notifies, want 2", len(calls))
	}
	if err := json.Unmarshal(stub.bodies[1], &notif); err != nil {
		t.Fatalf("decode removal notify: %v", err)
	}
	d = notif.SmPolicyDecision
	if d.PccRules == nil {
		t.Fatalf("removal notify must carry pccRules with a NULL entry: %s", stub.bodies[1])
	}
	if v, ok := (*d.PccRules)[ruleID]; !ok || v != nil {
		t.Fatalf("pccRules[%s] must be an explicit NULL entry (TS 29.512 §4.2.6.2.2): %s", ruleID, stub.bodies[1])
	}
	if v, ok := (*d.QosDecs)["qd-"+ruleID]; !ok || v != nil {
		t.Fatalf("qosDecs[qd-%s] must be NULL: %s", ruleID, stub.bodies[1])
	}
	// Wire-level: the JSON literally carries null (not a zero object).
	if !bytes.Contains(stub.bodies[1], []byte(`"`+ruleID+`":null`)) {
		t.Fatalf("removal must encode as JSON null: %s", stub.bodies[1])
	}
	// The persisted association dropped the rule entirely.
	dec = storedDecision(t, mem, testSUPI+"-5")
	if dec.PccRules != nil && (*dec.PccRules)[ruleID] != nil {
		t.Fatalf("association must not retain the removed rule")
	}
}

// TestPccRules_StaticFromYAML proves operator-authored static PCC
// rules ride the establishment decision (TS 29.512 §4.2.2.2 — the
// Create response already carries pccRules/qosDecs so the SMF can
// establish the dedicated flow with the session).
func TestPccRules_StaticFromYAML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.yaml")
	body := `
default:
  sessAmbr: { uplink: "100 Mbps", downlink: "500 Mbps" }
  qos: { fiveQi: 9, arpLevel: 8 }
  offline: true
  pccRules:
    - ruleId: "gaming-priority"
      precedence: 50
      flowDescs: ["permit out 17 from 10.60.0.5 to any 7777"]
      fiveQi: 7
      maxbrUl: "5 Mbps"
      maxbrDl: "5 Mbps"
`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	pol, err := policy.Load(p)
	if err != nil {
		t.Fatalf("policy.Load: %v", err)
	}

	mem := newMemState()
	h := server.New(pol, mem, nil)
	dec := createSMPolicy(t, server.Router(h))

	if dec.PccRules == nil {
		t.Fatalf("establishment decision must carry the static PCC rule")
	}
	rule := (*dec.PccRules)["gaming-priority"]
	if rule == nil || rule.Precedence == nil || int(*rule.Precedence) != 50 {
		t.Fatalf("static rule wrong: %+v", rule)
	}
	qd := (*dec.QosDecs)["qd-gaming-priority"]
	if qd == nil || qd.N5qi == nil || int(*qd.N5qi) != 7 {
		t.Fatalf("static QosData wrong: %+v", qd)
	}
	if qd.GbrUl != nil {
		t.Fatalf("non-GBR static rule must not carry gbrUl")
	}
}

// TestPccRules_NoFlowsNoRules pins the legacy shape: an app session
// without flow descriptions (the deployed nf/af shape) contributes no
// PCC rules — the decision keeps the exact pre-dynamic-QoS layout
// (no "pccRules"/"qosDecs" keys at all).
func TestPccRules_NoFlowsNoRules(t *testing.T) {
	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil)
	dec := createSMPolicy(t, server.Router(h))
	if dec.PccRules != nil || dec.QosDecs != nil {
		t.Fatalf("no-rules decision must omit pccRules/qosDecs: %+v", dec)
	}
	raw, _ := json.Marshal(dec)
	if bytes.Contains(raw, []byte("pccRules")) || bytes.Contains(raw, []byte("qosDecs")) {
		t.Fatalf("no-rules decision JSON must not contain the map keys: %s", raw)
	}
}
