// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smsf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmsf_smservice"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// fakeUDM records the Nudm_UECM smsf-3gpp-access traffic the SMSF
// sends (TS 29.503 §5.3.2.2.5 PUT / §5.3.2.4.5 DELETE) and can be
// flipped into failure mode to prove the best-effort posture.
type fakeUDM struct {
	mu      sync.Mutex
	puts    []map[string]any // decoded SmsfRegistration bodies
	deletes []string         // SUPIs
	fail    atomic.Bool
	srv     *httptest.Server
}

func newFakeUDM(t *testing.T) *fakeUDM {
	t.Helper()
	f := &fakeUDM{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.fail.Load() {
			http.Error(w, "udm down", http.StatusServiceUnavailable)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/nudm-uecm/v1/") || !strings.HasSuffix(r.URL.Path, "/registrations/smsf-3gpp-access") {
			http.NotFound(w, r)
			return
		}
		supi := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/nudm-uecm/v1/"), "/registrations/smsf-3gpp-access")
		switch r.Method {
		case http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			body["_supi"] = supi
			f.puts = append(f.puts, body)
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		case http.MethodDelete:
			f.mu.Lock()
			f.deletes = append(f.deletes, supi)
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// TestSMSF_UECM_ActivateDeactivate_E2E — with SMSF_UDM_ENDPOINT wired,
// Activate PUTs the SmsfRegistration (smsfInstanceId + plmnId +
// smsfSbiSupInd, TS 29.503 Table 6.2.6.2.6-1) and Deactivate DELETEs
// it; a dead UDM never blocks the activation lifecycle (best-effort).
// This closes the "UDM registration: later slice" note.
func TestSMSF_UECM_ActivateDeactivate_E2E(t *testing.T) {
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

	udm := newFakeUDM(t)
	smsfID := uuid.New()
	app, err := smsf.New(smsf.Config{
		UDSF: state.Config{
			Endpoint:        "http://" + udsfApp.SBIAddr(),
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		NfInstanceId: smsfID,
		SBIAddr:      "127.0.0.1:0",
		ProbeAddr:    "127.0.0.1:0",
		MetricsAddr:  "127.0.0.1:0",
		UDMEndpoint:  udm.srv.URL,
		PLMNMcc:      "001",
		PLMNMnc:      "01",
	})
	if err != nil {
		t.Fatalf("smsf.New: %v", err)
	}
	appCtx, cancelApp := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(appCtx) }()
	defer func() { cancelApp(); <-done }()
	waitReady(t, app.ProbeAddr())

	const supi = "imsi-001010000000042"
	base := "http://" + app.SBIAddr() + "/nsmsf-sms/v2/ue-contexts/" + supi
	activate := func(wantStatus int) {
		t.Helper()
		data, _ := json.Marshal(gen.UeSmsContextData{AccessType: gen.AccessType("3GPP_ACCESS"), AmfId: uuid.New()})
		req, _ := http.NewRequest(http.MethodPut, base, bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Activate: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != wantStatus {
			t.Fatalf("Activate status=%d, want %d", resp.StatusCode, wantStatus)
		}
	}

	// Activate → 201 + UECM PUT with the mandatory IEs.
	activate(http.StatusCreated)
	udm.mu.Lock()
	if len(udm.puts) != 1 {
		t.Fatalf("UDM saw %d PUTs, want 1", len(udm.puts))
	}
	put := udm.puts[0]
	udm.mu.Unlock()
	if put["_supi"] != supi {
		t.Errorf("PUT ueId=%v, want %s", put["_supi"], supi)
	}
	if put["smsfInstanceId"] != smsfID.String() {
		t.Errorf("smsfInstanceId=%v, want %s", put["smsfInstanceId"], smsfID)
	}
	plmn, _ := put["plmnId"].(map[string]any)
	if plmn == nil || plmn["mcc"] != "001" || plmn["mnc"] != "01" {
		t.Errorf("plmnId=%v, want mcc=001 mnc=01", put["plmnId"])
	}
	if put["smsfSbiSupInd"] != true {
		t.Errorf("smsfSbiSupInd=%v, want true", put["smsfSbiSupInd"])
	}

	// Deactivate → 204 + UECM DELETE.
	req, _ := http.NewRequest(http.MethodDelete, base, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Deactivate: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("Deactivate status=%d, want 204", resp.StatusCode)
	}
	udm.mu.Lock()
	if len(udm.deletes) != 1 || udm.deletes[0] != supi {
		t.Fatalf("UDM deletes=%v, want [%s]", udm.deletes, supi)
	}
	udm.mu.Unlock()

	// Best-effort: UDM down — the activation lifecycle still works.
	udm.fail.Store(true)
	activate(http.StatusCreated)
	req, _ = http.NewRequest(http.MethodDelete, base, nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Deactivate (UDM down): %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("Deactivate (UDM down) status=%d, want 204", resp.StatusCode)
	}
}
