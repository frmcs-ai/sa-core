// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package dccf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/ndccf_datamanagement"
	mfafgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nmfaf_3dadatamanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/dccf"
	"github.com/makemytechnology/mmt-studio-core/nf/mfaf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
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

func startDCCF(t *testing.T, udsfEP string) (*dccf.App, func()) {
	t.Helper()
	app, err := dccf.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dccf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestDCCF_DataSubscription_Failover stands up Valkey → UDSF →
// TSCTSF and drives the Ndccf_DataManagement data-subscription
// lifecycle (TS 29.565 §5.2.2.2 Subscribe, §5.2.2.7.2
// Unsubscribe):
//
//   - Subscribe returns 201 + Location.
//   - The north-star sub-test: replica A dies; a SECOND replica serves
//     the Unsubscribe for the subscription the first replica created
//     — proof the subscription lives in UDSF, not the pod.
//   - Unsubscribe of an unknown subscription is 404.
func TestDCCF_DataSubscription_Failover(t *testing.T) {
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

	dccfA, stopA := startDCCF(t, udsfEP)

	// --- Subscribe on replica A -------------------------------------
	cfg := gen.NdccfDataSubscription{
		DataSub:         gen.DataSubscription{DataType: "NF_LOAD"},
		DataNotifUri:    "http://nwdaf.test/callbacks/data",
		DataNotifCorrId: "corr-1",
	}
	raw, _ := json.Marshal(cfg)
	resp, err := http.Post("http://"+dccfA.SBIAddr()+"/ndccf-datamanagement/v1/data-subscriptions",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST subscriptions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Subscribe: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("Subscribe: no Location header")
	}
	subID := loc[strings.LastIndex(loc, "/")+1:]

	// --- North-star: replica A dies; replica B serves Unsubscribe -----
	stopA()
	dccfB, stopB := startDCCF(t, udsfEP)
	defer stopB()

	delURL := "http://" + dccfB.SBIAddr() + "/ndccf-datamanagement/v1/data-subscriptions/" + subID
	dreq, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("DELETE subscription: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("Unsubscribe on replica B: status %d, want 204 (subscription must come from UDSF)", dresp.StatusCode)
	}

	// --- Unsubscribe again → 404 --------------------------------------
	dreq2, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp2, err := http.DefaultClient.Do(dreq2)
	if err != nil {
		t.Fatalf("DELETE (2nd): %v", err)
	}
	_ = dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("Unsubscribe (2nd): status %d, want 404", dresp2.StatusCode)
	}
}

// TestDCCF_CollectedData_IngestThenFetch drives the collect-once data
// plane: two OAM load samples are ingested (TS 23.288 §6.2.3.2), then
// retrieved via Ndccf_DataManagement_Fetch (TS 29.574 §4.2.2.5). The
// north-star sub-test: replica A ingests, dies, and replica B serves
// the Fetch — proof the collected window lives in UDSF, not the pod.
func TestDCCF_CollectedData_IngestThenFetch(t *testing.T) {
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

	dccfA, stopA := startDCCF(t, udsfEP)
	base := "http://" + dccfA.SBIAddr() + "/ndccf-datamanagement/v1/collected-data"

	// Ingest two samples for NF type SMF on replica A.
	for _, load := range []int{40, 60} {
		s := telemetry.LoadSample{NFType: "SMF", NFInstanceID: "smf-1", LoadLevel: load, Timestamp: time.Now().UTC()}
		raw, _ := json.Marshal(s)
		resp, err := http.Post(base, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ingest: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("ingest: status %d, want 204", resp.StatusCode)
		}
	}

	// North-star: A dies, B serves the Fetch from UDSF.
	stopA()
	dccfB, stopB := startDCCF(t, udsfEP)
	defer stopB()

	resp, err := http.Get("http://" + dccfB.SBIAddr() + "/ndccf-datamanagement/v1/collected-data/SMF")
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch on replica B: status %d, want 200 (collected data must come from UDSF)", resp.StatusCode)
	}
	var out struct {
		Samples []telemetry.LoadSample `json:"samples"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Samples) != 2 {
		t.Fatalf("fetched %d samples, want 2", len(out.Samples))
	}
	if out.Samples[0].LoadLevel != 40 || out.Samples[1].LoadLevel != 60 {
		t.Errorf("samples not preserved in order: %+v", out.Samples)
	}

	// Fetch for an unknown NF type → 404.
	nf, err := http.Get("http://" + dccfB.SBIAddr() + "/ndccf-datamanagement/v1/collected-data/UPF")
	if err != nil {
		t.Fatalf("fetch unknown: %v", err)
	}
	_ = nf.Body.Close()
	if nf.StatusCode != http.StatusNotFound {
		t.Errorf("fetch unknown nfType: status %d, want 404", nf.StatusCode)
	}
}

// TestDCCF_E2E_IngestMFAFFanOut closes the messaging-framework leg
// end-to-end over real NFs (TS 23.288 §5A.3.2 — data delivery via a
// messaging framework): a consumer's notification endpoint is
// configured at the MFAF (Nmfaf_3daDataManagement_Configure, TS 29.576
// §4.2.2.2), the DCCF is started with the MFAF fan-out wired
// (DCCF_MFAF_ENDPOINT semantics via Config), and one datum ingested at
// the DCCF arrives at the consumer as an MfafNotification stamped with
// its correId (TS 29.576 §5.2.6.2).
func TestDCCF_E2E_IngestMFAFFanOut(t *testing.T) {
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

	// MFAF — the fan-out adaptor.
	mfafApp, err := mfaf.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mfaf.NewWithDeps: %v", err)
	}
	mfafCtx, cancelMFAF := context.WithCancel(context.Background())
	mfafDone := make(chan error, 1)
	go func() { mfafDone <- mfafApp.Run(mfafCtx) }()
	defer func() { cancelMFAF(); <-mfafDone }()
	waitReady(t, mfafApp.ProbeAddr())
	mfafEP := "http://" + mfafApp.SBIAddr()

	// The data consumer — records what the MFAF delivers.
	got := make(chan mfafgen.MfafNotification, 2)
	consumer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n mfafgen.MfafNotification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			t.Errorf("consumer: decode MfafNotification: %v", err)
		}
		got <- n
		w.WriteHeader(http.StatusNoContent)
	}))
	defer consumer.Close()

	// Configure the MFAF with the consumer's notification endpoint
	// (Nmfaf_3daDataManagement_Configure, TS 29.576 §4.2.2.2).
	consumerURI := consumer.URL + "/notif"
	cfg := mfafgen.MfafConfiguration{MessageConfigurations: []mfafgen.MessageConfiguration{
		{CorreId: "corr-e2e", NotificationURI: &consumerURI},
	}}
	cfgRaw, _ := json.Marshal(cfg)
	cfgResp, err := http.Post(mfafEP+"/nmfaf-3dadatamanagement/v1/configurations",
		"application/json", bytes.NewReader(cfgRaw))
	if err != nil {
		t.Fatalf("MFAF Configure: %v", err)
	}
	cfgLoc := cfgResp.Header.Get("Location")
	_ = cfgResp.Body.Close()
	if cfgResp.StatusCode != http.StatusCreated {
		t.Fatalf("MFAF Configure: status %d, want 201", cfgResp.StatusCode)
	}
	transRefId := cfgLoc[strings.LastIndex(cfgLoc, "/")+1:]

	// DCCF with the MFAF fan-out wired.
	dccfApp, err := dccf.New(dccf.Config{
		UDSF: state.Config{
			Endpoint:        udsfEP,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		SBIAddr:      "127.0.0.1:0",
		ProbeAddr:    "127.0.0.1:0",
		MetricsAddr:  "127.0.0.1:0",
		MFAFEndpoint: mfafEP,
		MFAFTransRef: transRefId,
	})
	if err != nil {
		t.Fatalf("dccf.New: %v", err)
	}
	dccfCtx, cancelDCCF := context.WithCancel(context.Background())
	dccfDone := make(chan error, 1)
	go func() { dccfDone <- dccfApp.Run(dccfCtx) }()
	defer func() { cancelDCCF(); <-dccfDone }()
	waitReady(t, dccfApp.ProbeAddr())

	// Ingest one datum at the DCCF.
	s := telemetry.LoadSample{NFType: "AMF", LoadLevel: 65, Timestamp: time.Now().UTC()}
	raw, _ := json.Marshal(s)
	resp, err := http.Post("http://"+dccfApp.SBIAddr()+"/ndccf-datamanagement/v1/collected-data",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ingest: status %d, want 204", resp.StatusCode)
	}

	// The MFAF delivers the datum to the configured consumer.
	select {
	case n := <-got:
		if n.CorreId == nil || *n.CorreId != "corr-e2e" {
			t.Errorf("correId = %v, want corr-e2e", n.CorreId)
		}
		if n.Data == nil {
			t.Fatal("MfafNotification without data")
		}
		if (*n.Data)["nfType"] != "AMF" || (*n.Data)["loadLevel"] != float64(65) {
			t.Errorf("delivered datum = %v, want the ingested sample", *n.Data)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("consumer never received the MFAF-delivered datum")
	}
}
