// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package pcf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	uep "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_uepolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
)

func startValkey(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		Image:        "valkey/valkey:7-alpine",
		ExposedPorts: []string{"6379/tcp"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("skip: cannot start valkey: %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "6379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

func waitReady(t *testing.T, probeAddr string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + probeAddr + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("probe never became ready")
}

func writePolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sm-policy.yaml")
	body := `
default:
  sessAmbr: { uplink: "100 Mbps", downlink: "500 Mbps" }
  qos: { fiveQi: 9, arpLevel: 8 }
  offline: true
rules:
  - dnn: internet
    snssai: { sst: 1, sd: "010203" }
    sessAmbr: { uplink: "200 Mbps", downlink: "1 Gbps" }
    qos: { fiveQi: 9, arpLevel: 6 }
    online: true
    offline: true
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func startPCF(t *testing.T, policyPath, udsfEP string) (*pcf.App, func()) {
	t.Helper()
	app, err := pcf.NewWithDeps(policyPath, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pcf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestPCF_SMPolicy_CreateDelete_Failover stands up Valkey → UDSF →
// PCF and exercises the SM Policy Association lifecycle
// (TS 29.512 §4.2.2.2 Create, §4.2.5 Delete):
//
//   - Create returns 201 + Location + a decision whose session rule
//     carries the rule-matched Session-AMBR and default QoS.
//   - The north-star sub-test: a SECOND PCF replica (same UDSF)
//     serves the Delete for the association the first replica
//     created — proof the association lives in UDSF, not the pod.
//   - Delete of an unknown association is 404.
func TestPCF_SMPolicy_CreateDelete_Failover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()

	udsfApp, err := udsf.NewWithValkey(valkeyEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.NewWithValkey: %v", err)
	}
	udsfCtx, cancelUDSF := context.WithCancel(context.Background())
	udsfDone := make(chan error, 1)
	go func() { udsfDone <- udsfApp.Run(udsfCtx) }()
	defer func() { cancelUDSF(); <-udsfDone }()
	waitReady(t, udsfApp.ProbeAddr())

	policyPath := writePolicy(t)
	pcfA, stopA := startPCF(t, policyPath, "http://"+udsfApp.SBIAddr())

	// --- Create on replica A -------------------------------------------
	sd := "010203"
	notif := common.Uri("http://smf.test/callbacks/sm-policy")
	reqBody := gen.SmPolicyContextData{
		Supi:            "imsi-001010000000001",
		PduSessionId:    5,
		PduSessionType:  common.IPV4,
		Dnn:             "internet",
		NotificationUri: notif,
		SliceInfo:       &common.Snssai{Sst: 1, Sd: &sd},
	}
	raw, _ := json.Marshal(reqBody)
	resp, err := http.Post(
		"http://"+pcfA.SBIAddr()+"/npcf-smpolicycontrol/v1/sm-policies",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST sm-policies: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST sm-policies: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("POST sm-policies: no Location header")
	}
	var decision gen.SmPolicyDecision
	if err := json.NewDecoder(resp.Body).Decode(&decision); err != nil {
		t.Fatalf("decode decision: %v", err)
	}
	if decision.SessRules == nil || len(*decision.SessRules) != 1 {
		t.Fatalf("decision: want exactly 1 session rule, got %+v", decision.SessRules)
	}
	rule := (*decision.SessRules)["default"]
	if rule.AuthSessAmbr == nil || rule.AuthSessAmbr.Uplink != "200 Mbps" || rule.AuthSessAmbr.Downlink != "1 Gbps" {
		t.Fatalf("session rule AMBR mismatch: %+v", rule.AuthSessAmbr)
	}
	if rule.AuthDefQos == nil || rule.AuthDefQos.N5qi == nil || *rule.AuthDefQos.N5qi != 9 {
		t.Fatalf("session rule 5QI mismatch: %+v", rule.AuthDefQos)
	}
	if rule.AuthDefQos.Arp == nil || rule.AuthDefQos.Arp.PriorityLevel == nil || *rule.AuthDefQos.Arp.PriorityLevel != 6 {
		t.Fatalf("session rule ARP mismatch: %+v", rule.AuthDefQos.Arp)
	}
	if decision.Online == nil || !*decision.Online {
		t.Fatalf("decision online: want true, got %+v", decision.Online)
	}

	// --- North-star: replica A dies; replica B serves Update + Delete --
	stopA()
	pcfB, stopB := startPCF(t, policyPath, "http://"+udsfApp.SBIAddr())
	defer stopB()

	// Update (TS 29.512 §4.2.4) on replica B — a reported trigger; the
	// PCF re-evaluates and returns the decision from the UDSF association.
	updBody, _ := json.Marshal(gen.SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: &[]gen.PolicyControlRequestTrigger{"AC_TY_CH"},
	})
	updURL := "http://" + pcfB.SBIAddr() +
		"/npcf-smpolicycontrol/v1/sm-policies/imsi-001010000000001-5/update"
	updResp, err := http.Post(updURL, "application/json", bytes.NewReader(updBody))
	if err != nil {
		t.Fatalf("POST update: %v", err)
	}
	if updResp.StatusCode != http.StatusOK {
		_ = updResp.Body.Close()
		t.Fatalf("Update on replica B: status %d, want 200 (association must come from UDSF)", updResp.StatusCode)
	}
	var updDec gen.SmPolicyDecision
	if err := json.NewDecoder(updResp.Body).Decode(&updDec); err != nil {
		t.Fatalf("decode update decision: %v", err)
	}
	_ = updResp.Body.Close()
	if updDec.SessRules == nil || len(*updDec.SessRules) != 1 {
		t.Fatalf("Update: want 1 session rule in the re-evaluated decision, got %+v", updDec.SessRules)
	}

	delURL := "http://" + pcfB.SBIAddr() +
		"/npcf-smpolicycontrol/v1/sm-policies/imsi-001010000000001-5/delete"
	delResp, err := http.Post(delURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST delete: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST delete on replica B: status %d, want 204 (association must come from UDSF)", delResp.StatusCode)
	}

	// --- Delete again → 404 --------------------------------------------
	delResp2, err := http.Post(delURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST delete (2nd): %v", err)
	}
	_ = delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("POST delete (2nd): status %d, want 404", delResp2.StatusCode)
	}
}

// TestPCF_UEPolicy_Failover exercises the Npcf_UEPolicyControl (URSP)
// association lifecycle (TS 29.525 §4.2.2.2 Create, §4.2.3.2 Update,
// §4.2.5 Delete): create on replica A, then have a SECOND replica
// update and delete the association from UDSF.
func TestPCF_UEPolicy_Failover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()

	udsfApp, err := udsf.NewWithValkey(valkeyEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.NewWithValkey: %v", err)
	}
	udsfCtx, cancelUDSF := context.WithCancel(context.Background())
	udsfDone := make(chan error, 1)
	go func() { udsfDone <- udsfApp.Run(udsfCtx) }()
	defer func() { cancelUDSF(); <-udsfDone }()
	waitReady(t, udsfApp.ProbeAddr())
	udsfEP := "http://" + udsfApp.SBIAddr()

	policyPath := writePolicy(t)
	pcfA, stopA := startPCF(t, policyPath, udsfEP)

	// Create a UE policy association on replica A.
	body, _ := json.Marshal(uep.PolicyAssociationRequest{
		NotificationUri: "http://amf.test/callbacks/uepolicy",
		Supi:            "imsi-001010000000042",
	})
	resp, err := http.Post("http://"+pcfA.SBIAddr()+"/npcf-ue-policy-control/v1/policies",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST policies: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Create UE policy: status %d, want 201", resp.StatusCode)
	}
	var assoc uep.PolicyAssociation
	if err := json.NewDecoder(resp.Body).Decode(&assoc); err != nil {
		t.Fatalf("decode PolicyAssociation: %v", err)
	}
	if assoc.Ursp == nil || *assoc.Ursp == "" {
		t.Fatalf("Create UE policy: no URSP delivered: %+v", assoc)
	}
	loc := resp.Header.Get("Location")
	polAssoID := loc[strings.LastIndex(loc, "/")+1:]

	// Replica A dies; replica B serves Update + Delete.
	stopA()
	pcfB, stopB := startPCF(t, policyPath, udsfEP)
	defer stopB()
	base := "http://" + pcfB.SBIAddr() + "/npcf-ue-policy-control/v1/policies/" + polAssoID

	updBody, _ := json.Marshal(uep.PolicyAssociationUpdateRequest{Triggers: &[]string{"PLMN_CH"}})
	updResp, err := http.Post(base+"/update", "application/json", bytes.NewReader(updBody))
	if err != nil {
		t.Fatalf("POST update: %v", err)
	}
	_ = updResp.Body.Close()
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("Update UE policy on replica B: status %d, want 200 (association must come from UDSF)", updResp.StatusCode)
	}

	dreq, _ := http.NewRequest(http.MethodDelete, base, nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("DELETE policies: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("Delete UE policy on replica B: status %d, want 204", dresp.StatusCode)
	}

	dreq2, _ := http.NewRequest(http.MethodDelete, base, nil)
	dresp2, _ := http.DefaultClient.Do(dreq2)
	_ = dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("Delete UE policy (2nd): status %d, want 404", dresp2.StatusCode)
	}
}
