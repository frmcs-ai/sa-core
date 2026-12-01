// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nssf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnssf_nssaiavailability"
	nssel "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnssf_nsselection"
	"github.com/makemytechnology/mmt-studio-core/nf/nssf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
)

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
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("probe never became ready")
}

func startValkeyForAvail(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		Image:        "valkey/valkey:7-alpine",
		ExposedPorts: []string{"6379/tcp"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req, Started: true,
	})
	if err != nil {
		t.Skipf("skip: cannot start valkey: %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "6379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

func startNSSFWithUDSF(t *testing.T, udsfEP string) (*nssf.App, func()) {
	t.Helper()
	app, err := nssf.NewWithUDSF(writePolicy(t), udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("nssf.NewWithUDSF: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestNSSF_NSSAIAvailability_Failover drives the Nnssf_NSSAIAvailability
// Update/Delete (TS 29.531 §5.3.2.2/.3): an AMF reports the S-NSSAIs it
// supports per TAI; a SECOND NSSF replica, after the first dies, serves
// the Delete for that stored availability — proof the per-NF record
// lives in UDSF, not the pod.
func TestNSSF_NSSAIAvailability_Failover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkeyForAvail(t, ctx)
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

	nssfA, stopA := startNSSFWithUDSF(t, udsfEP)

	const nfID = "3fa85f64-5717-4562-b3fc-2c963f66afa6"
	sd := "010203"
	info := gen.NssaiAvailabilityInfo{
		SupportedNssaiAvailabilityData: []gen.SupportedNssaiAvailabilityData{{
			Tai:                 nssel.Tai{Tac: "000001"},
			SupportedSnssaiList: []common.Snssai{{Sst: 1}, {Sst: 2, Sd: &sd}},
		}},
	}
	info.SupportedNssaiAvailabilityData[0].Tai.PlmnId.Mcc = "202"
	info.SupportedNssaiAvailabilityData[0].Tai.PlmnId.Mnc = "89"

	raw, _ := json.Marshal(info)
	putURL := "http://" + nssfA.SBIAddr() + "/nnssf-nssaiavailability/v1/nssai-availability/" + nfID
	req, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT nssai-availability: %v", err)
	}
	var auth gen.AuthorizedNssaiAvailabilityInfo
	_ = json.NewDecoder(resp.Body).Decode(&auth)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: status %d, want 200", resp.StatusCode)
	}
	if len(auth.AuthorizedNssaiAvailabilityData) != 1 ||
		len(auth.AuthorizedNssaiAvailabilityData[0].SupportedSnssaiList) != 2 {
		t.Fatalf("authorised availability = %+v, want 1 TAI with 2 S-NSSAIs", auth)
	}

	// North-star: replica A dies; replica B serves the Delete from UDSF.
	stopA()
	nssfB, stopB := startNSSFWithUDSF(t, udsfEP)
	defer stopB()

	delURL := "http://" + nssfB.SBIAddr() + "/nnssf-nssaiavailability/v1/nssai-availability/" + nfID
	delReq, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE on replica B: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE on replica B: status %d, want 204 (record must come from UDSF)", delResp.StatusCode)
	}

	// Second delete → 404.
	delReq2, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	delResp2, err := http.DefaultClient.Do(delReq2)
	if err != nil {
		t.Fatalf("DELETE (2nd): %v", err)
	}
	_ = delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE (2nd): status %d, want 404", delResp2.StatusCode)
	}
}
