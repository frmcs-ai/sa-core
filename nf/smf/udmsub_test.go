// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/smf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// fakeUDM serves Nudm_SDM GET sm-data for one provisioned SUPI and
// records the SUPIs queried. Unknown SUPIs answer 404 (no
// subscription), mirroring the real UDM's USER_NOT_FOUND.
type fakeUDM struct {
	mu          sync.Mutex
	provisioned string
	queried     []string
	srv         *httptest.Server
}

func newFakeUDM(provisionedSupi string) *fakeUDM {
	f := &fakeUDM{provisioned: provisionedSupi}
	// TS 29.500 V19.6.0 §5.2.1: Nudm is an SBI and therefore uses
	// HTTP/2. The fake is an NF peer, not a generic HTTP test server.
	f.srv = httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Path: /nudm-sdm/v2/{supi}/sm-data
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 4 || parts[0] != "nudm-sdm" || parts[3] != "sm-data" {
			http.NotFound(w, r)
			return
		}
		supi := parts[2]
		f.mu.Lock()
		f.queried = append(f.queried, supi)
		prov := f.provisioned
		f.mu.Unlock()
		if supi != prov {
			http.Error(w, `{"cause":"USER_NOT_FOUND"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"singleNssai":{"sst":1,"sd":"010203"},` +
			`"dnnConfigurations":{"internet":{` +
			`"sessionAmbr":{"uplink":"25 Mbps","downlink":"50 Mbps"},` +
			`"5gQosProfile":{"5qi":8,"priorityLevel":7}}}}]`))
	})))
	return f
}

func (f *fakeUDM) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.queried))
	copy(out, f.queried)
	return out
}

// fakeNSACF is an httptest NSACF for the PDU-session admission path.
// In rejectAll mode it fails every INCREASE (slice at max).
type fakeNSACF struct {
	mu        sync.Mutex
	rejectAll bool
	flags     []string
	srv       *httptest.Server
}

func newFakeNSACF() *fakeNSACF {
	f := &fakeNSACF{}
	// Nnsacf is covered by the same TS 29.500 V19.6.0 §5.2.1
	// mandatory HTTP/2 rule as the other SBI peers in this test rig.
	f.srv = httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nnsacf-nsac/v1/slices/pdus" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			PduACRequestInfo []struct {
				Supi             string `json:"supi"`
				AcuOperationList []struct {
					UpdateFlag string `json:"updateFlag"`
					Snssai     struct {
						Sst int `json:"sst"`
					} `json:"snssai"`
				} `json:"acuOperationList"`
			} `json:"pduACRequestInfo"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		failures := map[string][]map[string]any{}
		f.mu.Lock()
		for _, info := range req.PduACRequestInfo {
			for _, op := range info.AcuOperationList {
				f.flags = append(f.flags, op.UpdateFlag)
				if f.rejectAll && op.UpdateFlag == "INCREASE" {
					failures[info.Supi] = append(failures[info.Supi], map[string]any{
						"snssai":       map[string]any{"sst": op.Snssai.Sst},
						"failureCause": "EXCEED_MAX_PDU_NUM",
					})
				}
			}
		}
		f.mu.Unlock()
		resp := map[string]any{}
		if len(failures) > 0 {
			resp["acuFailureList"] = failures
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})))
	return f
}

func (f *fakeNSACF) setRejectAll(v bool) { f.mu.Lock(); f.rejectAll = v; f.mu.Unlock() }
func (f *fakeNSACF) recordedFlags() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.flags))
	copy(out, f.flags)
	return out
}

func startSMFWithNSACF(t *testing.T, dsn, udsfEP, pcfEP, amfEP, upfAddr, nsacfEP string) (*smf.App, func()) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	app, err := smf.New(smf.Config{
		DefaultQFI:       1,
		DB:               db.Config{DSN: dsn, MaxConns: 4, MinConns: 1, ConnectTimeout: 5 * time.Second, HealthCheckPeriod: 5 * time.Second},
		UDSF:             state.Config{Endpoint: udsfEP, APIVersion: "v1", RequestTimeout: 5 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second},
		UECIDR:           "10.47.0.0/24",
		UPFN4Addr:        upfAddr,
		N4NodeID:         "127.0.0.1",
		PCFEndpoint:      pcfEP,
		NSACFEndpoint:    nsacfEP,
		AMFCommEndpoint:  amfEP,
		SBIAddr:          "127.0.0.1:0",
		ProbeAddr:        "127.0.0.1:0",
		MetricsAddr:      "127.0.0.1:0",
		NotificationBase: "http://127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("smf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

func startSMFWithUDM(t *testing.T, dsn, udsfEP, pcfEP, amfEP, upfAddr, udmEP string) (*smf.App, func()) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	app, err := smf.New(smf.Config{
		DefaultQFI:       1,
		DB:               db.Config{DSN: dsn, MaxConns: 4, MinConns: 1, ConnectTimeout: 5 * time.Second, HealthCheckPeriod: 5 * time.Second},
		UDSF:             state.Config{Endpoint: udsfEP, APIVersion: "v1", RequestTimeout: 5 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second},
		UECIDR:           "10.46.0.0/24",
		UPFN4Addr:        upfAddr,
		N4NodeID:         "127.0.0.1",
		PCFEndpoint:      pcfEP,
		UDMEndpoint:      udmEP,
		AMFCommEndpoint:  amfEP,
		SBIAddr:          "127.0.0.1:0",
		ProbeAddr:        "127.0.0.1:0",
		MetricsAddr:      "127.0.0.1:0",
		NotificationBase: "http://127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("smf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// postCreate drives Create SM Context and returns (status, cause).
func postCreate(t *testing.T, sbiAddr, supi, dnn string, psi int) (int, string) {
	t.Helper()
	n1 := buildEstablishmentRequest(t, uint8(psi), 1)
	createJSON, _ := json.Marshal(map[string]any{
		"supi":               supi,
		"pduSessionId":       psi,
		"dnn":                dnn,
		"sNssai":             map[string]any{"sst": 1, "sd": "010203"},
		"servingNfId":        "9f7d5a3c-1b2e-4d6f-8a90-123456789abc",
		"anType":             "3GPP_ACCESS",
		"ratType":            "NR",
		"requestType":        "INITIAL_REQUEST",
		"smContextStatusUri": "http://amf.test/callbacks/sm-context-status/1",
		"n1SmMsg":            map[string]any{"contentId": "n1SmMsg"},
	})
	ct, body, err := sbi.BuildRelated(createJSON, []sbi.BinaryPart{
		{ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: n1},
	})
	if err != nil {
		t.Fatalf("build multipart: %v", err)
	}
	resp, err := http.Post("http://"+sbiAddr+"/nsmf-pdusession/v1/sm-contexts", ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST sm-contexts: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var pd struct {
		Cause string `json:"cause"`
	}
	_ = json.Unmarshal(raw, &pd)
	return resp.StatusCode, pd.Cause
}

// TestSMF_NSACF_PDUAdmission proves the SMF→NSACF wiring (TS 29.536
// §5.2.2.3): establishment reports an INCREASE, a rejected INCREASE
// (slice at max) fails the establishment with 403
// INSUFFICIENT_RESOURCES_SLICE, and release reports a DECREASE.
func TestSMF_NSACF_PDUAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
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

	_, upfAddr := startFakeUPF(t)
	amfSrv, _ := startFakeAMF(t)

	nsacf := newFakeNSACF()
	defer nsacf.srv.Close()

	smfApp, stop := startSMFWithNSACF(t, dsn, udsfEP,
		"http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr, nsacf.srv.URL)
	defer stop()

	const supi = "imsi-001010000000050"

	// Establishment → 201, and the NSACF saw an INCREASE.
	if st, cause := postCreate(t, smfApp.SBIAddr(), supi, "internet", 7); st != http.StatusCreated {
		t.Fatalf("admitted PDU: status %d (cause %q), want 201", st, cause)
	}
	if flags := nsacf.recordedFlags(); len(flags) != 1 || flags[0] != "INCREASE" {
		t.Fatalf("NSACF flags after establish = %v, want [INCREASE]", flags)
	}

	// Release → 204, and the NSACF saw a DECREASE.
	relURL := "http://" + smfApp.SBIAddr() + "/nsmf-pdusession/v1/sm-contexts/" + supi + "-7/release"
	relResp, err := http.Post(relURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST release: %v", err)
	}
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusNoContent {
		t.Fatalf("release: status %d, want 204", relResp.StatusCode)
	}
	if flags := nsacf.recordedFlags(); len(flags) != 2 || flags[1] != "DECREASE" {
		t.Fatalf("NSACF flags after release = %v, want [INCREASE DECREASE]", flags)
	}

	// New session, NSACF rejects → 403 INSUFFICIENT_RESOURCES_SLICE.
	nsacf.setRejectAll(true)
	if st, cause := postCreate(t, smfApp.SBIAddr(), supi, "internet", 8); st != http.StatusForbidden || cause != "INSUFFICIENT_RESOURCES_SLICE" {
		t.Fatalf("rejected PDU: status %d cause %q, want 403 INSUFFICIENT_RESOURCES_SLICE", st, cause)
	}
}

// TestSMF_UDM_SubscriptionCheck proves the SMF→UDM Nudm_SDM wiring
// (TS 23.502 §4.3.2.2.1 step 4): establishment fetches the Session
// Management subscription data, rejects a DNN outside the subscribed
// DNN configurations with DNN_NOT_SUPPORTED, rejects a SUPI without
// sm-data with SUBSCRIPTION_DENIED (TS 29.502 §5.2.2.2), and admits
// the subscribed DNN.
func TestSMF_UDM_SubscriptionCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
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

	_, upfAddr := startFakeUPF(t)
	amfSrv, _ := startFakeAMF(t)

	const supi = "imsi-001010000000042"
	udm := newFakeUDM(supi)
	defer udm.srv.Close()

	smfApp, stop := startSMFWithUDM(t, dsn, udsfEP,
		"http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr, udm.srv.URL)
	defer stop()

	// Subscribed DNN → 201, and the UDM was consulted for the SUPI.
	if st, cause := postCreate(t, smfApp.SBIAddr(), supi, "internet", 5); st != http.StatusCreated {
		t.Fatalf("subscribed DNN: status %d (cause %q), want 201", st, cause)
	}
	if got := udm.seen(); len(got) == 0 || got[0] != supi {
		t.Fatalf("UDM saw %v, want [%s ...]", got, supi)
	}

	// DNN outside the subscription → 403 DNN_NOT_SUPPORTED.
	if st, cause := postCreate(t, smfApp.SBIAddr(), supi, "enterprise", 6); st != http.StatusForbidden || cause != "DNN_NOT_SUPPORTED" {
		t.Fatalf("unsubscribed DNN: status %d cause %q, want 403 DNN_NOT_SUPPORTED", st, cause)
	}

	// SUPI with no sm-data → 403 SUBSCRIPTION_DENIED.
	if st, cause := postCreate(t, smfApp.SBIAddr(), "imsi-001010000000999", "internet", 5); st != http.StatusForbidden || cause != "SUBSCRIPTION_DENIED" {
		t.Fatalf("unknown SUPI: status %d cause %q, want 403 SUBSCRIPTION_DENIED", st, cause)
	}
}
