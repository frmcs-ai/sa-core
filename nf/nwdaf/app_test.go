// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nwdaf_test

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

	es "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_eventssubscription"
	mp "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_mlmodelprovision"
	"github.com/makemytechnology/mmt-studio-core/nf/dccf"
	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf"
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

func startNWDAF(t *testing.T, udsfEP string) (*nwdaf.App, func()) {
	t.Helper()
	app, err := nwdaf.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("nwdaf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestNWDAF_Subscription_Failover_and_Analytics stands up Valkey →
// UDSF → NWDAF and exercises both services:
//
//   - Nnwdaf_EventsSubscription Subscribe (TS 29.520 §4.2.2.2) returns
//     201 + Location; the north-star sub-test: replica A dies and a
//     SECOND replica serves the Unsubscribe (§4.2.2.4) from UDSF.
//   - Nnwdaf_AnalyticsInfo GetAnalytics (§4.3.2.2) answers on any
//     replica (stateless), deterministically per event.
func TestNWDAF_Subscription_Failover_and_Analytics(t *testing.T) {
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

	nwdafA, stopA := startNWDAF(t, udsfEP)

	// --- Subscribe on replica A ----------------------------------------
	sub := es.NnwdafEventsSubscription{
		NotificationURI:    "http://pcf.test/callbacks/analytics",
		EventSubscriptions: []es.EventSubscription{{Event: es.NwdafEvent("NF_LOAD")}},
	}
	raw, _ := json.Marshal(sub)
	resp, err := http.Post("http://"+nwdafA.SBIAddr()+"/nnwdaf-eventssubscription/v1/subscriptions",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST subscriptions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST subscriptions: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("POST subscriptions: no Location header")
	}
	subID := loc[strings.LastIndex(loc, "/")+1:]

	// --- MTLF: create an ML-model provisioning subscription on A -------
	mlSub := mp.NwdafMLModelProvSubsc{
		NotifUri:      "http://anlf.test/callbacks/mlmodel",
		MLEventSubscs: []mp.MLEventSubscription{{MLEvent: mp.NwdafEvent("NF_LOAD")}},
	}
	mlRaw, _ := json.Marshal(mlSub)
	mlResp, err := http.Post("http://"+nwdafA.SBIAddr()+"/nnwdaf-mlmodelprovision/v1/subscriptions",
		"application/json", bytes.NewReader(mlRaw))
	if err != nil {
		t.Fatalf("POST ml subscriptions: %v", err)
	}
	if mlResp.StatusCode != http.StatusCreated {
		_ = mlResp.Body.Close()
		t.Fatalf("POST ml subscriptions: status %d, want 201", mlResp.StatusCode)
	}
	mlLoc := mlResp.Header.Get("Location")
	_ = mlResp.Body.Close()
	mlSubID := mlLoc[strings.LastIndex(mlLoc, "/")+1:]

	// Without a DCCF collector the NWDAF returns the TS 29.520 no-
	// analytics error instead of manufacturing a load value.
	a0, err := http.Get("http://" + nwdafA.SBIAddr() + "/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&nf-type=SMF")
	if err != nil {
		t.Fatalf("GET analytics on A: %v", err)
	}
	_ = a0.Body.Close()
	if a0.StatusCode != http.StatusNotFound {
		t.Fatalf("GET analytics on A: status %d, want 404", a0.StatusCode)
	}

	// --- North-star: replica A dies; replica B serves Unsubscribe ------
	stopA()
	nwdafB, stopB := startNWDAF(t, udsfEP)
	defer stopB()

	delURL := "http://" + nwdafB.SBIAddr() + "/nnwdaf-eventssubscription/v1/subscriptions/" + subID
	req, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	delResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE subscription: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE on replica B: status %d, want 204 (subscription must come from UDSF)", delResp.StatusCode)
	}

	// --- Delete again → 404 --------------------------------------------
	req2, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	delResp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("DELETE (2nd): %v", err)
	}
	_ = delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE (2nd): status %d, want 404", delResp2.StatusCode)
	}

	// --- MTLF north-star: replica B serves the ML Unsubscribe ----------
	mlDelURL := "http://" + nwdafB.SBIAddr() + "/nnwdaf-mlmodelprovision/v1/subscriptions/" + mlSubID
	mlDelReq, _ := http.NewRequest(http.MethodDelete, mlDelURL, nil)
	mlDelResp, err := http.DefaultClient.Do(mlDelReq)
	if err != nil {
		t.Fatalf("DELETE ml subscription: %v", err)
	}
	_ = mlDelResp.Body.Close()
	if mlDelResp.StatusCode != http.StatusNoContent {
		t.Fatalf("ML Unsubscribe on replica B: status %d, want 204 (MTLF subscription must come from UDSF)", mlDelResp.StatusCode)
	}

	// Replica B preserves the same fail-closed no-data behavior.
	aResp, err := http.Get("http://" + nwdafB.SBIAddr() + "/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&nf-type=SMF")
	if err != nil {
		t.Fatalf("GET analytics: %v", err)
	}
	defer aResp.Body.Close()
	if aResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET analytics: status %d, want 404", aResp.StatusCode)
	}

	// Missing event-id → 400.
	bad, err := http.Get("http://" + nwdafB.SBIAddr() + "/nnwdaf-analyticsinfo/v1/analytics")
	if err != nil {
		t.Fatalf("GET analytics (no event): %v", err)
	}
	_ = bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("GET analytics without event-id: status %d, want 400", bad.StatusCode)
	}
}

// TestNWDAF_E2E_IngestComputeNotify closes the analytics eventing loop
// end-to-end over real NFs: telemetry is ingested at the DCCF (the
// collect-once point, TS 23.288 §6.2.3.2), the NWDAF AnLF computes NF
// load analytics over it (TS 23.288 §6.5), and the freshly computed
// analytic is delivered to the subscriber's notificationURI as a
// TS 29.520 §4.2.2.4 NnwdafEventsSubscriptionNotification — with the
// subscription persisted in UDSF, so a replacement NWDAF replica could
// have run the same fan-out.
func TestNWDAF_E2E_IngestComputeNotify(t *testing.T) {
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

	// DCCF — the collect-once point.
	dccfApp, err := dccf.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dccf.NewWithDeps: %v", err)
	}
	dccfCtx, cancelDCCF := context.WithCancel(context.Background())
	dccfDone := make(chan error, 1)
	go func() { dccfDone <- dccfApp.Run(dccfCtx) }()
	defer func() { cancelDCCF(); <-dccfDone }()
	waitReady(t, dccfApp.ProbeAddr())
	dccfEP := "http://" + dccfApp.SBIAddr() + "/ndccf-datamanagement/v1"

	// NWDAF wired to the DCCF (the OTel→DCCF→NWDAF pipeline).
	nwdafApp, err := nwdaf.New(nwdaf.Config{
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
		DCCFEndpoint: dccfEP,
	})
	if err != nil {
		t.Fatalf("nwdaf.New: %v", err)
	}
	nwdafCtx, cancelNWDAF := context.WithCancel(context.Background())
	nwdafDone := make(chan error, 1)
	go func() { nwdafDone <- nwdafApp.Run(nwdafCtx) }()
	defer func() { cancelNWDAF(); <-nwdafDone }()
	waitReady(t, nwdafApp.ProbeAddr())

	// The analytics consumer (e.g. a PCF) — records the notification.
	notifs := make(chan es.NnwdafEventsSubscriptionNotification, 2)
	consumer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n es.NnwdafEventsSubscriptionNotification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			t.Errorf("consumer: decode notification: %v", err)
		}
		notifs <- n
		w.WriteHeader(http.StatusNoContent) // §4.2.2.4.2
	}))
	defer consumer.Close()

	// Subscribe to NF_LOAD (TS 29.520 §4.2.2.2).
	sub := es.NnwdafEventsSubscription{
		NotificationURI:    consumer.URL + "/callbacks/analytics",
		EventSubscriptions: []es.EventSubscription{{Event: es.NFLOAD}},
	}
	raw, _ := json.Marshal(sub)
	resp, err := http.Post("http://"+nwdafApp.SBIAddr()+"/nnwdaf-eventssubscription/v1/subscriptions",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST subscriptions: %v", err)
	}
	loc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST subscriptions: status %d, want 201", resp.StatusCode)
	}
	subID := loc[strings.LastIndex(loc, "/")+1:]

	// Ingest SMF load telemetry at the DCCF (what the OTel bridge does).
	for _, load := range []int{40, 60, 80} {
		s := telemetry.LoadSample{NFType: "SMF", LoadLevel: load, Timestamp: time.Now().UTC()}
		body, _ := json.Marshal(s)
		ir, err := http.Post(dccfEP+"/collected-data", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("ingest: %v", err)
		}
		_ = ir.Body.Close()
		if ir.StatusCode != http.StatusNoContent {
			t.Fatalf("ingest: status %d, want 204", ir.StatusCode)
		}
	}

	// Trigger the computation (TS 29.520 §4.3.2.2) — the fresh analytic
	// fans out to the subscriber.
	ar, err := http.Get("http://" + nwdafApp.SBIAddr() + "/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&nf-type=SMF")
	if err != nil {
		t.Fatalf("GET analytics: %v", err)
	}
	_ = ar.Body.Close()
	if ar.StatusCode != http.StatusOK {
		t.Fatalf("GET analytics: status %d, want 200", ar.StatusCode)
	}

	select {
	case n := <-notifs:
		if n.SubscriptionId != subID {
			t.Errorf("notification subscriptionId = %s, want %s", n.SubscriptionId, subID)
		}
		if n.EventNotifications == nil || len(*n.EventNotifications) != 1 || (*n.EventNotifications)[0].Event != es.NFLOAD {
			t.Fatalf("eventNotifications = %+v, want one NF_LOAD entry", n.EventNotifications)
		}
		infos := (*n.EventNotifications)[0].NfLoadLevelInfos
		if infos == nil || len(*infos) != 1 {
			t.Fatalf("nfLoadLevelInfos = %v, want 1 entry", infos)
		}
		info := (*infos)[0]
		if info.NfType != "SMF" {
			t.Errorf("nfType = %s, want SMF", info.NfType)
		}
		if info.NfLoadLevelAverage == nil || *info.NfLoadLevelAverage != 60 {
			t.Errorf("nfLoadLevelAverage = %v, want 60 (mean of the ingested 40,60,80)", info.NfLoadLevelAverage)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("subscriber never received the TS 29.520 notification")
	}
}
