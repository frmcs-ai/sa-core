// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// AF influence on traffic routing (TS 29.514 §4.2.2.8 →
// TS 29.512 §4.2.6.2.12): an app session carrying "afRoutReq" derives
// PCC rules referencing a TrafficControlData decision ("refTcData" →
// "traffContDecs" with "routeToLocs"), a routing-only request derives
// NO QosData (nothing UE-visible), and app-session deletion removes
// the traffic-control decision via NULL map entries (§4.2.6.2.2).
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

const testDNAI = "dnai-edge-1"

// postRoutingAppSession creates an app session whose single media
// component carries flow descriptions plus an afRoutReq toward
// testDNAI. withQoS=false is the routing-only shape (no media type,
// no bandwidths).
func postRoutingAppSession(t *testing.T, h http.Handler, withQoS bool) string {
	t.Helper()
	s := common.Supi(testSUPI)
	dnn := testDNN
	sd := testSD
	fDescs := []string{testDLDesc, testULDesc}
	sub := pa.MediaSubComponent{FNum: 1, FDescs: &fDescs}
	profID := "edge-profile-1"
	locs := []common.RouteToLocation{{Dnai: testDNAI, RouteProfId: &profID}}
	mc := pa.MediaComponent{
		MedCompN:    1,
		AfRoutReq:   &pa.AfRoutingRequirement{RouteToLocs: &locs},
		MedSubComps: &map[string]pa.MediaSubComponent{"1": sub},
	}
	if withQoS {
		medType := pa.MediaType("VIDEO")
		bw := common.BitRate("20 Mbps")
		mc.MedType, mc.MarBwUl, mc.MarBwDl = &medType, &bw, &bw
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

// TestPccRules_AFRoutingDerivation pins the routing-only derivation:
// pccRule with refTcData (and NO refQosData/qosDecs) + traffContDecs
// with the verbatim routeToLocs — the exact shape the SMF's ULCL
// insertion binds on — and the NULL-entry removal.
func TestPccRules_AFRoutingDerivation(t *testing.T) {
	stub := newSMFStub()
	defer stub.srv.Close()

	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil).
		WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{}))
	smRouter, paRouter := server.Router(h), server.PolicyAuthRouter(h)

	createBoundSMPolicy(t, smRouter, stub.srv.URL+"/callbacks/sm-policy/ref1")

	id := postRoutingAppSession(t, paRouter, false /* routing-only */)
	if calls := stub.calls(); len(calls) != 1 {
		t.Fatalf("routing app-session: %d notifies, want 1 (%v)", len(calls), calls)
	}

	var notif struct {
		SmPolicyDecision *npcf.SmPolicyDecision `json:"smPolicyDecision"`
	}
	if err := json.Unmarshal(stub.bodies[0], &notif); err != nil {
		t.Fatalf("decode notify: %v", err)
	}
	d := notif.SmPolicyDecision
	if d == nil || d.PccRules == nil || d.TraffContDecs == nil {
		t.Fatalf("decision must carry pccRules + traffContDecs: %s", stub.bodies[0])
	}
	ruleID := "af-" + id + "-1-1"
	rule := (*d.PccRules)[ruleID]
	if rule == nil {
		t.Fatalf("pccRules missing %q: %s", ruleID, stub.bodies[0])
	}
	tcID := "tc-" + ruleID
	if rule.RefTcData == nil || len(*rule.RefTcData) != 1 || (*rule.RefTcData)[0] != tcID {
		t.Fatalf("refTcData = %v, want [%s] (TS 29.512 §4.2.6.2.1)", rule.RefTcData, tcID)
	}
	// Routing-only: no QoS flow — nothing UE-visible.
	if rule.RefQosData != nil {
		t.Fatalf("routing-only rule must carry no refQosData: %+v", rule)
	}
	if d.QosDecs != nil {
		t.Fatalf("routing-only decision must carry no qosDecs: %s", stub.bodies[0])
	}
	if rule.FlowInfos == nil || len(*rule.FlowInfos) != 2 {
		t.Fatalf("flowInfos = %v, want the 2 fDescs", rule.FlowInfos)
	}
	tc := (*d.TraffContDecs)[tcID]
	if tc == nil || tc.TcId != tcID {
		t.Fatalf("traffContDecs missing %q: %s", tcID, stub.bodies[0])
	}
	if tc.RouteToLocs == nil || len(*tc.RouteToLocs) != 1 {
		t.Fatalf("routeToLocs = %v, want 1 entry", tc.RouteToLocs)
	}
	loc := (*tc.RouteToLocs)[0]
	if string(loc.Dnai) != testDNAI || loc.RouteProfId == nil || *loc.RouteProfId != "edge-profile-1" {
		t.Fatalf("RouteToLocation = %+v, want dnai=%s routeProfId=edge-profile-1", loc, testDNAI)
	}

	// Raw-JSON attribute-name pin (spec-exact wire names — TS 29.512
	// §5.6.2.10 / TS 29.571 §5.4.4.15).
	for _, want := range []string{`"traffContDecs"`, `"refTcData"`, `"tcId"`, `"routeToLocs"`, `"dnai"`, `"routeProfId"`} {
		if !bytes.Contains(stub.bodies[0], []byte(want)) {
			t.Fatalf("notify body missing attribute %s: %s", want, stub.bodies[0])
		}
	}

	// Persisted association carries the live traffic-control decision.
	dec := storedDecision(t, mem, testSUPI+"-5")
	if dec.TraffContDecs == nil || (*dec.TraffContDecs)[tcID] == nil {
		t.Fatalf("association decision must persist the TrafficControlData")
	}

	// --- removal: app-session delete → NULL map entries ---
	deleteAppSession(t, paRouter, id)
	if calls := stub.calls(); len(calls) != 2 {
		t.Fatalf("app-session delete: %d notifies, want 2", len(calls))
	}
	if err := json.Unmarshal(stub.bodies[1], &notif); err != nil {
		t.Fatalf("decode removal notify: %v", err)
	}
	d = notif.SmPolicyDecision
	if v, ok := (*d.PccRules)[ruleID]; !ok || v != nil {
		t.Fatalf("pccRules[%s] must be NULL (TS 29.512 §4.2.6.2.2): %s", ruleID, stub.bodies[1])
	}
	if v, ok := (*d.TraffContDecs)[tcID]; !ok || v != nil {
		t.Fatalf("traffContDecs[%s] must be NULL: %s", tcID, stub.bodies[1])
	}
	if !bytes.Contains(stub.bodies[1], []byte(`"`+tcID+`":null`)) {
		t.Fatalf("tc removal must encode as JSON null: %s", stub.bodies[1])
	}
}

// TestPccRules_AFRoutingWithQoS proves routing composes with QoS: a
// VIDEO component with afRoutReq derives BOTH refQosData (dedicated
// flow) and refTcData (steering) on the same rule.
func TestPccRules_AFRoutingWithQoS(t *testing.T) {
	stub := newSMFStub()
	defer stub.srv.Close()

	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil).
		WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{}))
	createBoundSMPolicy(t, server.Router(h), stub.srv.URL+"/callbacks/sm-policy/ref1")

	id := postRoutingAppSession(t, server.PolicyAuthRouter(h), true /* with QoS */)

	var notif struct {
		SmPolicyDecision *npcf.SmPolicyDecision `json:"smPolicyDecision"`
	}
	if err := json.Unmarshal(stub.bodies[0], &notif); err != nil {
		t.Fatalf("decode notify: %v", err)
	}
	d := notif.SmPolicyDecision
	ruleID := "af-" + id + "-1-1"
	rule := (*d.PccRules)[ruleID]
	if rule == nil {
		t.Fatalf("pccRules missing %q", ruleID)
	}
	if rule.RefQosData == nil || (*rule.RefQosData)[0] != "qd-"+ruleID {
		t.Fatalf("QoS+routing rule must keep refQosData: %+v", rule)
	}
	if rule.RefTcData == nil || (*rule.RefTcData)[0] != "tc-"+ruleID {
		t.Fatalf("QoS+routing rule must carry refTcData: %+v", rule)
	}
	if d.QosDecs == nil || (*d.QosDecs)["qd-"+ruleID] == nil {
		t.Fatalf("QoS+routing decision must carry the QosData")
	}
	if d.TraffContDecs == nil || (*d.TraffContDecs)["tc-"+ruleID] == nil {
		t.Fatalf("QoS+routing decision must carry the TrafficControlData")
	}
}
