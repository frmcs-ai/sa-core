// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package adrf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nadrf_datamanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/adrf"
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

func startADRF(t *testing.T, udsfEP string) (*adrf.App, func()) {
	t.Helper()
	app, err := adrf.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("adrf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestADRF_DataRepository_Failover stands up Valkey → UDSF → ADRF and
// exercises the Nadrf_DataManagement repository CRUD (TS 29.575
// §4.2.2.2 Store, §4.2.2.5 Retrieve, §4.2.2.9 Delete):
//
//   - Store returns 201 + Location.
//   - The north-star sub-test: replica A dies; a SECOND replica
//     retrieves AND deletes the record the first replica stored — proof
//     the analytics data lives in UDSF, not the pod.
//   - Retrieve of an unknown record is 404.
func TestADRF_DataRepository_Failover(t *testing.T) {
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

	adrfA, stopA := startADRF(t, udsfEP)

	// --- Store on replica A --------------------------------------------
	desc := "nf-load samples for slice 1"
	rec := gen.NadrfDataStoreRecord{
		DataSetTag: gen.DataSetTag{DataSetId: "ds-nfload-001", DataSetDesc: &desc},
		Payload:    strptr(`{"samples":[41,43,40]}`),
	}
	raw, _ := json.Marshal(rec)
	resp, err := http.Post("http://"+adrfA.SBIAddr()+"/nadrf-datamanagement/v1/data-store-records",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST data-store-records: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Store: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("Store: no Location header")
	}
	id := loc[strings.LastIndex(loc, "/")+1:]

	// --- North-star: replica A dies; replica B retrieves + deletes -----
	stopA()
	adrfB, stopB := startADRF(t, udsfEP)
	defer stopB()

	base := "http://" + adrfB.SBIAddr() + "/nadrf-datamanagement/v1/data-store-records/" + id
	getResp, err := http.Get(base)
	if err != nil {
		t.Fatalf("GET record: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("Retrieve on replica B: status %d, want 200 (record must come from UDSF)", getResp.StatusCode)
	}
	var got gen.NadrfDataStoreRecord
	if err := json.NewDecoder(getResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if got.DataSetTag.DataSetId != "ds-nfload-001" || got.Payload == nil {
		t.Fatalf("retrieved record mismatch: %+v", got)
	}

	dreq, _ := http.NewRequest(http.MethodDelete, base, nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("DELETE record: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("Delete on replica B: status %d, want 204", dresp.StatusCode)
	}

	// --- Retrieve after delete → 404 -----------------------------------
	getResp2, err := http.Get(base)
	if err != nil {
		t.Fatalf("GET (2nd): %v", err)
	}
	_ = getResp2.Body.Close()
	if getResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("Retrieve after delete: status %d, want 404", getResp2.StatusCode)
	}
}

func strptr(s string) *string { return &s }
