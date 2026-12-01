// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// app_afnotify_test.go — the reverse AF-notification loop end-to-end at
// the app level against a REAL PCF + AF + UDSF (Valkey): an AF creates
// an app session subscribing to SUCCESSFUL_RESOURCES_ALLOCATION; the
// SMF's PCC-rule outcome report (Npcf_SMPolicyControl_Update, TS 29.512
// §4.2.4) is delivered to the PCF, which maps the rule back to the app
// session and notifies the AF (Npcf_PolicyAuthorization_Notify,
// TS 29.514 §4.2.5.2); the AF surfaces the per-flow QoS-readiness the
// northbound (IMS P-CSCF / MCX) caller reads back.
//
// The SMF's forward N2 leg has its own real-stack coverage in
// nf/smf/app_qosmod_test.go; here the SMF's §4.2.4 report is issued
// directly against the PCF (the AMF/gNB/UPF legs are out of scope for
// the reverse loop), so this test composes the PCF+AF halves without
// Postgres. The rule id is the real one the PCF minted for the AF app
// session, so the correlation is exercised for real.
package af_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/af"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
)

func TestAFNotify_ReverseLoop_EndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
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

	pcfApp, err := pcf.NewWithDeps(writePolicy(t), udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pcf.NewWithDeps: %v", err)
	}
	pcfCtx, cancelPCF := context.WithCancel(context.Background())
	pcfDone := make(chan error, 1)
	go func() { pcfDone <- pcfApp.Run(pcfCtx) }()
	defer func() { cancelPCF(); <-pcfDone }()
	waitReady(t, pcfApp.ProbeAddr())
	pcfEP := "http://" + pcfApp.SBIAddr()

	afApp, err := af.NewWithDeps(pcfEP, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("af.NewWithDeps: %v", err)
	}
	afCtx, cancelAF := context.WithCancel(context.Background())
	afDone := make(chan error, 1)
	go func() { afDone <- afApp.Run(afCtx) }()
	defer func() { cancelAF(); <-afDone }()
	waitReady(t, afApp.ProbeAddr())
	afBase := "http://" + afApp.SBIAddr()

	const supi = "imsi-001010000000007"

	// --- 1. Establish the SM Policy Association (the SMF's role) ----------
	// so the app session session-binds and the PCF holds the association
	// the report targets.
	smBody, _ := json.Marshal(map[string]any{
		"supi":            supi,
		"pduSessionId":    5,
		"pduSessionType":  "IPV4",
		"dnn":             "internet",
		"notificationUri": "http://smf.test/callbacks/sm-policy/ref7",
		"sliceInfo":       map[string]any{"sst": 1, "sd": "010203"},
	})
	smResp, err := http.Post(pcfEP+"/npcf-smpolicycontrol/v1/sm-policies", "application/json", bytes.NewReader(smBody))
	if err != nil {
		t.Fatalf("create sm-policy: %v", err)
	}
	if smResp.StatusCode != http.StatusCreated {
		t.Fatalf("create sm-policy status %d", smResp.StatusCode)
	}
	_ = smResp.Body.Close()

	// --- 2. AF creates a session subscribing to the allocation events ----
	afReq, _ := json.Marshal(map[string]any{
		"notifUri":  "http://caller.test/cb",
		"supi":      supi,
		"dnn":       "internet",
		"snssai":    map[string]any{"sst": 1, "sd": "010203"},
		"mediaType": "AUDIO",
		"marBwUl":   "10 Mbps",
		"flows": []map[string]any{
			{"proto": 17, "dst": "10.60.0.1", "dstPort": "5004"},
		},
		"subscribeEvents": []string{"SUCCESSFUL_RESOURCES_ALLOCATION", "FAILED_RESOURCES_ALLOCATION"},
	})
	afResp, err := http.Post(afBase+"/naf-session/v1/sessions", "application/json", bytes.NewReader(afReq))
	if err != nil {
		t.Fatalf("create af-session: %v", err)
	}
	if afResp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(afResp.Body)
		t.Fatalf("create af-session status %d (body %s)", afResp.StatusCode, raw)
	}
	afLoc := afResp.Header.Get("Location")
	_ = afResp.Body.Close()
	afSessionID := afLoc[strings.LastIndex(afLoc, "/")+1:]

	// Recover the PCF app-session id from the AF record (GET the session).
	pcfAppSessID := getAFSession(t, afBase, afSessionID).PCFAppSessID
	if pcfAppSessID == "" {
		t.Fatal("AF did not record the PCF app-session id")
	}

	// The PCC rule the PCF minted for this app session's first flow
	// (pccrules.go scheme "af-{appSessionId}-{medCompN}-{fNum}").
	ruleID := "af-" + pcfAppSessID + "-1-1"

	// --- 3. The SMF reports the flow ADMITTED (ruleStatus ACTIVE) --------
	// directly against the PCF's SM policy Update (TS 29.512 §4.2.4).
	upd, _ := json.Marshal(map[string]any{
		"ruleReports": []map[string]any{
			{"pccRuleIds": []string{ruleID}, "ruleStatus": "ACTIVE"},
		},
	})
	updResp, err := http.Post(pcfEP+"/npcf-smpolicycontrol/v1/sm-policies/"+supi+"-5/update",
		"application/json", bytes.NewReader(upd))
	if err != nil {
		t.Fatalf("sm-policy update: %v", err)
	}
	if updResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(updResp.Body)
		t.Fatalf("sm-policy update status %d (body %s)", updResp.StatusCode, raw)
	}
	_ = updResp.Body.Close()

	// --- 4. The AF now surfaces SUCCESSFUL_RESOURCES_ALLOCATION ----------
	// (the PCF→AF notify is synchronous within the Update handler).
	sess := getAFSession(t, afBase, afSessionID)
	if sess.LastEvent == nil {
		t.Fatal("AF surfaced no QoS event — the reverse loop did not close")
	}
	if sess.LastEvent.Event != "SUCCESSFUL_RESOURCES_ALLOCATION" {
		t.Fatalf("AF lastEvent = %q, want SUCCESSFUL_RESOURCES_ALLOCATION", sess.LastEvent.Event)
	}
	if len(sess.LastEvent.Flows) != 1 || sess.LastEvent.Flows[0].MedCompN != 1 {
		t.Fatalf("AF lastEvent flows = %+v, want medCompN 1", sess.LastEvent.Flows)
	}
}

// afSessionView mirrors nf/af/internal/server.AFSession for read-back.
type afSessionView struct {
	PCFAppSessID string `json:"pcfAppSessionId"`
	LastEvent    *struct {
		Event string `json:"event"`
		Flows []struct {
			MedCompN int   `json:"medCompN"`
			FNums    []int `json:"fNums"`
		} `json:"flows"`
	} `json:"lastEvent"`
}

func getAFSession(t *testing.T, afBase, id string) afSessionView {
	t.Helper()
	resp, err := http.Get(afBase + "/naf-session/v1/sessions/" + id)
	if err != nil {
		t.Fatalf("GET af-session: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET af-session status %d", resp.StatusCode)
	}
	var v afSessionView
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatalf("decode af-session: %v", err)
	}
	return v
}
