// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nudm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// fakeDisp records the gmm calls the callback consumer makes and can
// simulate the CM-IDLE refusal / unknown-UE outcomes.
type fakeDisp struct {
	mu sync.Mutex

	networkErr error // returned by DispatchNetworkDeregistration
	localErr   error // returned by DispatchLocalDeregistration

	networkCalls []struct {
		Supi  string
		Rereg bool
		Cause uint8
	}
	localCalls []struct {
		Supi        string
		AMFUENGAPID int64
	}
}

func (f *fakeDisp) DispatchNetworkDeregistration(_ context.Context, supi string, rereg bool, cause uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networkCalls = append(f.networkCalls, struct {
		Supi  string
		Rereg bool
		Cause uint8
	}{supi, rereg, cause})
	return f.networkErr
}

func (f *fakeDisp) DispatchLocalDeregistration(_ context.Context, supi string, amfUeNgapID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.localCalls = append(f.localCalls, struct {
		Supi        string
		AMFUENGAPID int64
	}{supi, amfUeNgapID})
	return f.localErr
}

func postNotification(t *testing.T, srv *httptest.Server, supi string, ctxID int64, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(
		fmt.Sprintf("%s/%s/%d", srv.URL, supi, ctxID),
		"application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatalf("POST notification: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

const cbSupi = "imsi-202839000000001"

// TestCallback_CauseMapping pins the DeregistrationData→procedure
// mapping (package comment): which reasons drive the MT
// DEREGISTRATION REQUEST (and with which re-registration indication)
// and which are local context release only.
func TestCallback_CauseMapping(t *testing.T) {
	cases := []struct {
		reason    string
		wantLocal bool
		wantRereg bool
	}{
		{"UE_INITIAL_REGISTRATION", true, false},
		{"5GS_TO_EPS_MOBILITY", true, false},
		{"5GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION", true, false},
		{"REREGISTRATION_REQUIRED", false, true},
		{"UE_REGISTRATION_AREA_CHANGE", false, true},
		{"SUBSCRIPTION_WITHDRAWN", false, false},
		{"OPERATOR_DETERMINED_BARRING", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			f := &fakeDisp{}
			srv := httptest.NewServer(sbihttp.H2C(CallbackRouter(f, nil)))
			defer srv.Close()

			resp := postNotification(t, srv, cbSupi, 42,
				fmt.Sprintf(`{"deregReason":%q,"accessType":"3GPP_ACCESS"}`, tc.reason))
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("status=%d, want 204", resp.StatusCode)
			}
			if tc.wantLocal {
				if len(f.localCalls) != 1 || len(f.networkCalls) != 0 {
					t.Fatalf("local=%d network=%d, want local-only", len(f.localCalls), len(f.networkCalls))
				}
				if f.localCalls[0].Supi != cbSupi || f.localCalls[0].AMFUENGAPID != 42 {
					t.Fatalf("local call = %+v, want supi=%s ctx=42", f.localCalls[0], cbSupi)
				}
				return
			}
			if len(f.networkCalls) != 1 || len(f.localCalls) != 0 {
				t.Fatalf("local=%d network=%d, want network-only", len(f.localCalls), len(f.networkCalls))
			}
			if f.networkCalls[0].Rereg != tc.wantRereg {
				t.Fatalf("rereg=%v, want %v", f.networkCalls[0].Rereg, tc.wantRereg)
			}
			if f.networkCalls[0].Cause != 0 {
				t.Fatalf("5GMM cause=%d, want 0 (IE omitted)", f.networkCalls[0].Cause)
			}
		})
	}
}

// TestCallback_CMIdleFallsBackToLocalDereg — the composition under
// test: DispatchNetworkDeregistration refuses a CM-IDLE UE, and the
// consumer falls back to the local implicit de-registration so the
// spec's outcome (UE deregistered) holds regardless of reachability.
func TestCallback_CMIdleFallsBackToLocalDereg(t *testing.T) {
	f := &fakeDisp{networkErr: gmm.ErrUEInCMIdle}
	srv := httptest.NewServer(sbihttp.H2C(CallbackRouter(f, nil)))
	defer srv.Close()

	resp := postNotification(t, srv, cbSupi, 42,
		`{"deregReason":"SUBSCRIPTION_WITHDRAWN","accessType":"3GPP_ACCESS"}`)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d, want 204", resp.StatusCode)
	}
	if len(f.networkCalls) != 1 || len(f.localCalls) != 1 {
		t.Fatalf("network=%d local=%d, want 1 network attempt then 1 local fallback",
			len(f.networkCalls), len(f.localCalls))
	}
	if f.localCalls[0].AMFUENGAPID != 42 {
		t.Fatalf("fallback ctx=%d, want 42 (the callback's context id)", f.localCalls[0].AMFUENGAPID)
	}
}

// TestCallback_UnknownUEConsumedIdempotently — a stale notification
// for a UE this AMF no longer holds answers 204: the deregistered
// outcome already holds.
func TestCallback_UnknownUEConsumedIdempotently(t *testing.T) {
	f := &fakeDisp{networkErr: fmt.Errorf("gmm: resolve SUPI: %w", state.ErrNotFound)}
	srv := httptest.NewServer(sbihttp.H2C(CallbackRouter(f, nil)))
	defer srv.Close()

	resp := postNotification(t, srv, cbSupi, 42,
		`{"deregReason":"SUBSCRIPTION_WITHDRAWN"}`)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d, want 204", resp.StatusCode)
	}
}

// TestCallback_BadRequests — undecodable body, unknown reason, bad
// context id.
func TestCallback_BadRequests(t *testing.T) {
	f := &fakeDisp{}
	srv := httptest.NewServer(sbihttp.H2C(CallbackRouter(f, nil)))
	defer srv.Close()

	for name, do := range map[string]func() *http.Response{
		"bad json":       func() *http.Response { return postNotification(t, srv, cbSupi, 42, `{`) },
		"unknown reason": func() *http.Response { return postNotification(t, srv, cbSupi, 42, `{"deregReason":"NO_SUCH_REASON"}`) },
		"bad ctx id": func() *http.Response {
			resp, err := http.Post(srv.URL+"/"+cbSupi+"/zero", "application/json",
				bytes.NewReader([]byte(`{"deregReason":"SUBSCRIPTION_WITHDRAWN"}`)))
			if err != nil {
				t.Fatalf("POST: %v", err)
			}
			t.Cleanup(func() { _ = resp.Body.Close() })
			return resp
		},
	} {
		if resp := do(); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status=%d, want 400", name, resp.StatusCode)
		}
	}
	if len(f.networkCalls)+len(f.localCalls) != 0 {
		t.Errorf("dispatcher was driven by a rejected notification")
	}
}

// TestClient_RegisterServingAMF pins the wire shape of the UECM PUT
// (TS 29.503 §5.3.2.2.2 / Table 6.2.6.2.2-1) including the
// context-scoped deregCallbackUri.
func TestClient_RegisterServingAMF(t *testing.T) {
	amfID := uuid.MustParse("11111111-1111-1111-1111-111111111111")

	var gotPath string
	var gotBody map[string]any
	udm := httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("method=%s, want PUT", r.Method)
		}
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusCreated)
	})))
	defer udm.Close()

	cli, err := New(Config{
		Endpoint:      udm.URL,
		AMFInstanceID: amfID,
		MCC:           "202", MNC: "839",
		AMFIDHex:     "020040",
		CallbackBase: "http://amf.example:8080",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := cli.RegisterServingAMF(context.Background(), cbSupi, 77); err != nil {
		t.Fatalf("RegisterServingAMF: %v", err)
	}

	wantPath := "/nudm-uecm/v1/" + cbSupi + "/registrations/amf-3gpp-access"
	if gotPath != wantPath {
		t.Errorf("path=%q, want %q", gotPath, wantPath)
	}
	if gotBody["amfInstanceId"] != amfID.String() {
		t.Errorf("amfInstanceId=%v, want %s", gotBody["amfInstanceId"], amfID)
	}
	wantCb := "http://amf.example:8080" + DeregCallbackPath + "/" + cbSupi + "/77"
	if gotBody["deregCallbackUri"] != wantCb {
		t.Errorf("deregCallbackUri=%v, want %s", gotBody["deregCallbackUri"], wantCb)
	}
	if gotBody["ratType"] != "NR" {
		t.Errorf("ratType=%v, want NR", gotBody["ratType"])
	}
	guami, _ := gotBody["guami"].(map[string]any)
	if guami == nil || guami["amfId"] != "020040" {
		t.Errorf("guami=%v, want amfId=020040", gotBody["guami"])
	}

	// UDM down → error surfaces (the caller in gmm logs and proceeds —
	// the best-effort half lives there).
	udm.Close()
	if err := cli.RegisterServingAMF(context.Background(), cbSupi, 77); err == nil {
		t.Fatalf("RegisterServingAMF against closed UDM: want error")
	}
}
