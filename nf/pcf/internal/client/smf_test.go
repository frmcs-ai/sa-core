// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package client_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
)

func testDecision() npcf.SmPolicyDecision {
	ambr := common.Ambr{Uplink: "200 Mbps", Downlink: "1 Gbps"}
	online := true
	return npcf.SmPolicyDecision{
		SessRules: &map[string]npcf.SessionRule{
			"default": {SessRuleId: "default", AuthSessAmbr: &ambr},
		},
		Online: &online,
	}
}

// TestSMFNotifier_UpdateNotify proves the exact wire shape the SMF's
// SmPolicyUpdateNotify handler expects: POST {notificationUri}/update
// with an SmPolicyNotification carrying "smPolicyDecision" and
// "resourceUri" (TS 29.512 §4.2.3.2).
func TestSMFNotifier_UpdateNotify(t *testing.T) {
	var (
		gotMethod, gotPath, gotCT string
		gotBody                   []byte
		calls                     int
	)
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		gotMethod, gotPath, gotCT = r.Method, r.URL.Path, r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent) // §4.2.3.2 success without trigger info
	}))
	defer stub.Close()

	n := client.NewSMFNotifier(client.SMFNotifyConfig{})
	notifURI := stub.URL + "/callbacks/sm-policy/imsi-001010000000001-5"
	resURI := "http://pcf.test/npcf-smpolicycontrol/v1/sm-policies/imsi-001010000000001-5"
	if err := n.UpdateNotify(context.Background(), notifURI, resURI, testDecision()); err != nil {
		t.Fatalf("UpdateNotify: %v", err)
	}

	if calls != 1 {
		t.Fatalf("stub calls = %d, want 1", calls)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %s, want POST", gotMethod)
	}
	if want := "/callbacks/sm-policy/imsi-001010000000001-5/update"; gotPath != want {
		t.Fatalf("path = %q, want %q", gotPath, want)
	}
	if gotCT != "application/json" {
		t.Fatalf("content-type = %q, want application/json", gotCT)
	}
	// Decode with the same narrow shape the SMF handler declares.
	var notif struct {
		ResourceUri      string                 `json:"resourceUri"`
		SmPolicyDecision *npcf.SmPolicyDecision `json:"smPolicyDecision"`
	}
	if err := json.Unmarshal(gotBody, &notif); err != nil {
		t.Fatalf("decode body: %v (body %s)", err, gotBody)
	}
	if notif.ResourceUri != resURI {
		t.Fatalf("resourceUri = %q, want %q", notif.ResourceUri, resURI)
	}
	want := testDecision()
	if notif.SmPolicyDecision == nil || !reflect.DeepEqual(*notif.SmPolicyDecision, want) {
		t.Fatalf("smPolicyDecision = %+v, want %+v", notif.SmPolicyDecision, want)
	}
}

// TestSMFNotifier_Errors covers the ProblemDetails-aware failure path
// and the URI guard.
func TestSMFNotifier_Errors(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"status":400,"cause":"PENDING_TRANSACTION","detail":"collision"}`))
	}))
	defer stub.Close()

	n := client.NewSMFNotifier(client.SMFNotifyConfig{})
	err := n.UpdateNotify(context.Background(), stub.URL+"/cb", "res", testDecision())
	if err == nil {
		t.Fatal("want error on 400")
	}
	if !strings.Contains(err.Error(), "PENDING_TRANSACTION") || !strings.Contains(err.Error(), "collision") {
		t.Fatalf("error should carry ProblemDetails cause+detail, got: %v", err)
	}

	if err := n.UpdateNotify(context.Background(), "smf.test/cb", "res", testDecision()); err == nil {
		t.Fatal("want error for non-http notificationUri")
	}
}
