// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package chf_test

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

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nchf_convergedcharging"
	"github.com/makemytechnology/mmt-studio-core/nf/chf"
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

func startCHF(t *testing.T, udsfEP string) (*chf.App, func()) {
	t.Helper()
	app, err := chf.NewWithDeps(1<<20, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("chf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

func startCHFQuota(t *testing.T, grantVolume, sessionCredit int64, udsfEP string) (*chf.App, func()) {
	t.Helper()
	app, err := chf.NewWithDepsQuota(grantVolume, sessionCredit, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("chf.NewWithDepsQuota: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

func chargingReq(seq int, used *int64) gen.ChargingDataRequest {
	supi := "imsi-001010000000001"
	reqUnit := int64(1 << 20)
	mu := gen.MultipleUnitUsage{
		RatingGroup:   10,
		RequestedUnit: &gen.RequestedUnit{TotalVolume: &reqUnit},
	}
	if used != nil {
		mu.UsedUnitContainer = &[]gen.UsedUnitContainer{{
			QuotaManagementIndicator: "QUOTA_MANAGEMENT_SUSPENDED",
			TotalVolume:              used,
		}}
	}
	return gen.ChargingDataRequest{
		InvocationSequenceNumber: seq,
		InvocationTimeStamp:      time.Now().UTC(),
		SubscriberIdentifier:     &supi,
		NfConsumerIdentification: gen.NFIdentification{NodeFunctionality: gen.NodeFunctionality("SMF")},
		MultipleUnitUsage:        &[]gen.MultipleUnitUsage{mu},
	}
}

func postJSON(t *testing.T, url string, body any) *http.Response {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	} else {
		r = bytes.NewReader(nil)
	}
	resp, err := http.Post(url, "application/json", r)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	return resp
}

// TestCHF_ConvergedCharging_Lifecycle_Failover stands up Valkey → UDSF
// → CHF and exercises the Nchf_ConvergedCharging session lifecycle
// (TS 32.291 §5.2.2.2 Create, §5.2.2.3 Update, §5.2.2.4 Release):
//
//   - Create returns 201 + Location + a granted-unit per rating group.
//   - The north-star sub-test: a SECOND CHF replica (same UDSF) serves
//     the Update and Release for the session the first replica created
//     — proof the charging session lives in UDSF, not the pod, and the
//     SMF's next CCR lands on a peer with no double-debit.
//   - Update/Release of an unknown chargingDataRef is 404.
func TestCHF_ConvergedCharging_Lifecycle_Failover(t *testing.T) {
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
	chfA, stopA := startCHF(t, udsfEP)

	// --- Create on replica A -------------------------------------------
	resp := postJSON(t, "http://"+chfA.SBIAddr()+"/nchf-convergedcharging/v3/chargingdata", chargingReq(1, nil))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Create: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("Create: no Location header")
	}
	ref := loc[strings.LastIndex(loc, "/")+1:]
	if ref == "" {
		t.Fatalf("Create: empty chargingDataRef in Location %q", loc)
	}
	var cr gen.ChargingDataResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		t.Fatalf("decode Create response: %v", err)
	}
	if cr.MultipleUnitInformation == nil || len(*cr.MultipleUnitInformation) != 1 {
		t.Fatalf("Create: want 1 granted rating group, got %+v", cr.MultipleUnitInformation)
	}
	g := (*cr.MultipleUnitInformation)[0]
	if g.RatingGroup != 10 || g.GrantedUnit == nil || g.GrantedUnit.TotalVolume == nil || *g.GrantedUnit.TotalVolume != 1<<20 {
		t.Fatalf("Create: granted-unit mismatch: %+v", g)
	}

	// --- North-star: replica A dies; replica B serves Update + Release --
	stopA()
	chfB, stopB := startCHF(t, udsfEP)
	defer stopB()

	base := "http://" + chfB.SBIAddr() + "/nchf-convergedcharging/v3/chargingdata/" + ref
	used := int64(512 << 10)
	updResp := postJSON(t, base+"/update", chargingReq(2, &used))
	_ = updResp.Body.Close()
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("Update on replica B: status %d, want 200 (session must come from UDSF)", updResp.StatusCode)
	}

	relResp := postJSON(t, base+"/release", chargingReq(3, &used))
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusNoContent {
		t.Fatalf("Release on replica B: status %d, want 204", relResp.StatusCode)
	}

	// --- Release again → 404 -------------------------------------------
	rel2 := postJSON(t, base+"/release", nil)
	_ = rel2.Body.Close()
	if rel2.StatusCode != http.StatusNotFound {
		t.Fatalf("Release (2nd): status %d, want 404", rel2.StatusCode)
	}

	// --- Update on unknown ref → 404 -----------------------------------
	unk := "http://" + chfB.SBIAddr() + "/nchf-convergedcharging/v3/chargingdata/does-not-exist/update"
	unkResp := postJSON(t, unk, chargingReq(4, nil))
	_ = unkResp.Body.Close()
	if unkResp.StatusCode != http.StatusNotFound {
		t.Fatalf("Update unknown ref: status %d, want 404", unkResp.StatusCode)
	}
}

// firstResultCode decodes a ChargingDataResponse and returns the result
// code + granted volume of its first MultipleUnitInformation entry.
func firstResultCode(t *testing.T, resp *http.Response) (string, int64) {
	t.Helper()
	var cr gen.ChargingDataResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		t.Fatalf("decode ChargingDataResponse: %v", err)
	}
	if cr.MultipleUnitInformation == nil || len(*cr.MultipleUnitInformation) == 0 {
		return "", 0
	}
	mui := (*cr.MultipleUnitInformation)[0]
	var granted int64
	if mui.GrantedUnit != nil && mui.GrantedUnit.TotalVolume != nil {
		granted = *mui.GrantedUnit.TotalVolume
	}
	var rc string
	if mui.ResultCode != nil {
		rc = string(*mui.ResultCode)
	}
	return rc, granted
}

// TestCHF_OnlineQuota_Exhaustion exercises the enriched online-charging
// engine (TS 32.291 §6.1.3.2): quota is granted per rating group up to
// the session credit ceiling, then QUOTA_LIMIT_REACHED is returned.
// grantVolume = 1 MiB, sessionCredit = 2 MiB → two grants, then denial.
func TestCHF_OnlineQuota_Exhaustion(t *testing.T) {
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

	app, stop := startCHFQuota(t, 1<<20, 2<<20, udsfEP)
	defer stop()
	baseURL := "http://" + app.SBIAddr() + "/nchf-convergedcharging/v3/chargingdata"

	// Create → first grant (SUCCESS, 1 MiB).
	resp := postJSON(t, baseURL, chargingReq(1, nil))
	if resp.StatusCode != http.StatusCreated {
		_ = resp.Body.Close()
		t.Fatalf("Create: status %d, want 201", resp.StatusCode)
	}
	ref := resp.Header.Get("Location")
	ref = ref[strings.LastIndex(ref, "/")+1:]
	rc, granted := firstResultCode(t, resp)
	_ = resp.Body.Close()
	if rc != "SUCCESS" || granted != 1<<20 {
		t.Fatalf("Create grant: rc=%q granted=%d, want SUCCESS/1MiB", rc, granted)
	}

	updURL := baseURL + "/" + ref + "/update"

	// Update #1 (report 1 MiB used) → second grant reaches the ceiling.
	used := int64(1 << 20)
	r2 := postJSON(t, updURL, chargingReq(2, &used))
	rc, granted = firstResultCode(t, r2)
	_ = r2.Body.Close()
	if rc != "SUCCESS" || granted != 1<<20 {
		t.Fatalf("Update#1 grant: rc=%q granted=%d, want SUCCESS/1MiB", rc, granted)
	}

	// Update #2 → session credit exhausted → QUOTA_LIMIT_REACHED, no grant.
	r3 := postJSON(t, updURL, chargingReq(3, &used))
	rc, granted = firstResultCode(t, r3)
	_ = r3.Body.Close()
	if rc != "QUOTA_LIMIT_REACHED" || granted != 0 {
		t.Fatalf("Update#2: rc=%q granted=%d, want QUOTA_LIMIT_REACHED/0", rc, granted)
	}

	// Release → 204 (writes the final CDR).
	rel := postJSON(t, baseURL+"/"+ref+"/release", chargingReq(4, &used))
	_ = rel.Body.Close()
	if rel.StatusCode != http.StatusNoContent {
		t.Fatalf("Release: status %d, want 204", rel.StatusCode)
	}
}
