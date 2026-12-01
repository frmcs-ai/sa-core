// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nrf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
)

func startPostgres(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	c, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_nrf_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		// WithWaitStrategy alone caps at 60s; lift to 300s for slow
		// Docker hosts.
		testcontainers.WithWaitStrategyAndDeadline(300*time.Second,
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(300*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres (Docker?): %v", err)
	}
	dsn, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(c)
		t.Fatalf("DSN: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(c) }
}

func startNRF(t *testing.T, dsn string) (*nrf.App, func()) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	app, err := nrf.NewWithDB(
		dsn, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0",
		60, 5*time.Second,
	)
	if err != nil {
		t.Fatalf("nrf.NewWithDB: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + app.ProbeAddr() + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				goto ready
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatal("NRF never became ready")
	return nil, nil
ready:
	var once sync.Once
	return app, func() {
		once.Do(func() { cancel(); <-done })
	}
}

// buildSampleProfile constructs a minimal valid NFProfile for an AUSF
// pretending to register.
func buildSampleProfile(id uuid.UUID, nfType gen.NFType) gen.NFProfile {
	hbt := 30
	cap_ := 100
	load := 10
	fqdn := "ausf.5gc.svc.cluster.local"
	v4 := []string{"10.0.0.42"}
	return gen.NFProfile{
		NfInstanceId:   id,
		NfType:         nfType,
		NfStatus:       gen.NFStatus("REGISTERED"),
		HeartBeatTimer: &hbt,
		Capacity:       &cap_,
		Load:           &load,
		Fqdn:           &fqdn,
		Ipv4Addresses:  &v4,
	}
}

func putProfile(t *testing.T, base string, id uuid.UUID, body gen.NFProfile) *http.Response {
	t.Helper()
	blob, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPut,
		base+"/nnrf-nfm/v1/nf-instances/"+id.String(), bytes.NewReader(blob))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	return resp
}

func patchProfile(t *testing.T, base string, id uuid.UUID, patches []gen.PatchItem) *http.Response {
	t.Helper()
	blob, err := json.Marshal(patches)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPatch,
		base+"/nnrf-nfm/v1/nf-instances/"+id.String(), bytes.NewReader(blob))
	req.Header.Set("Content-Type", "application/json-patch+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PATCH: %v", err)
	}
	return resp
}

func getProfile(t *testing.T, base string, id uuid.UUID) *http.Response {
	t.Helper()
	resp, err := http.Get(base + "/nnrf-nfm/v1/nf-instances/" + id.String())
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	return resp
}

func deleteProfile(t *testing.T, base string, id uuid.UUID) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodDelete,
		base+"/nnrf-nfm/v1/nf-instances/"+id.String(), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	return resp
}

func TestNRF_RegisterLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	app, stop := startNRF(t, dsn)
	defer stop()

	base := "http://" + app.SBIAddr()
	id := uuid.New()

	// 1. PUT → 201 Created on first write.
	resp := putProfile(t, base, id, buildSampleProfile(id, "AUSF"))
	if resp.StatusCode != http.StatusCreated {
		body, _ := readAll(resp)
		t.Fatalf("first PUT status=%d body=%s, want 201", resp.StatusCode, body)
	}
	_ = resp.Body.Close()

	// 2. PUT same id again → 200 OK (full replace).
	resp = putProfile(t, base, id, buildSampleProfile(id, "AUSF"))
	if resp.StatusCode != http.StatusOK {
		body, _ := readAll(resp)
		t.Fatalf("re-PUT status=%d body=%s, want 200", resp.StatusCode, body)
	}
	_ = resp.Body.Close()

	// 3. PATCH heartbeat-only (test op) → 204.
	resp = patchProfile(t, base, id, []gen.PatchItem{{Op: "test", Path: "/nfStatus", Value: "REGISTERED"}})
	if resp.StatusCode != http.StatusNoContent {
		body, _ := readAll(resp)
		t.Fatalf("heartbeat PATCH status=%d body=%s, want 204", resp.StatusCode, body)
	}
	_ = resp.Body.Close()

	// 4. PATCH replace /load → 204.
	resp = patchProfile(t, base, id, []gen.PatchItem{{Op: "replace", Path: "/load", Value: 42}})
	if resp.StatusCode != http.StatusNoContent {
		body, _ := readAll(resp)
		t.Fatalf("replace-load PATCH status=%d body=%s, want 204", resp.StatusCode, body)
	}
	_ = resp.Body.Close()

	// 5. PATCH disallowed path → 400 UNSUPPORTED_PATCH.
	resp = patchProfile(t, base, id, []gen.PatchItem{{Op: "replace", Path: "/fqdn", Value: "x"}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("disallowed PATCH status=%d, want 400", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 6. GET → 200, load echoes back as 42.
	resp = getProfile(t, base, id)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", resp.StatusCode)
	}
	var got gen.NFProfile
	_ = json.NewDecoder(resp.Body).Decode(&got)
	_ = resp.Body.Close()
	if got.Load == nil || *got.Load != 42 {
		t.Fatalf("got.Load = %v, want 42", got.Load)
	}

	// 7. Register a second AUSF + an AMF + an UDM and list AUSFs.
	id2 := uuid.New()
	_ = putProfile(t, base, id2, buildSampleProfile(id2, "AUSF"))
	id3 := uuid.New()
	_ = putProfile(t, base, id3, buildSampleProfile(id3, "AMF"))
	id4 := uuid.New()
	_ = putProfile(t, base, id4, buildSampleProfile(id4, "UDM"))

	resp, err := http.Get(base + "/nnrf-nfm/v1/nf-instances?nf-type=AUSF")
	if err != nil {
		t.Fatalf("LIST: %v", err)
	}
	var listBody map[string]map[string]map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&listBody)
	_ = resp.Body.Close()
	if len(listBody["_links"]) != 2 {
		t.Fatalf("list returned %d AUSF entries, want 2 (got %#v)", len(listBody["_links"]), listBody)
	}

	// 8. DELETE → 204. Subsequent GET → 404.
	resp = deleteProfile(t, base, id)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status=%d, want 204", resp.StatusCode)
	}
	_ = resp.Body.Close()

	resp = getProfile(t, base, id)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("post-DELETE GET status=%d, want 404", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

// TestNRF_FailoverViaPostgres is the north-star sub-test for the NRF:
// register a profile via one NRF pod, kill the pod, start a peer pod
// against the same Postgres, GET the profile — it survives.
func TestNRF_FailoverViaPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	dsn, downPG := startPostgres(t, ctx)
	defer downPG()

	// NRF replica 1.
	nrf1, stop1 := startNRF(t, dsn)
	id := uuid.New()
	resp := putProfile(t, "http://"+nrf1.SBIAddr(), id, buildSampleProfile(id, "AUSF"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first PUT status=%d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Kill replica 1.
	stop1()

	// Replica 2 starts against the same Postgres.
	nrf2, stop2 := startNRF(t, dsn)
	defer stop2()

	resp = getProfile(t, "http://"+nrf2.SBIAddr(), id)
	if resp.StatusCode != http.StatusOK {
		body, _ := readAll(resp)
		t.Fatalf("peer GET status=%d body=%s, want 200", resp.StatusCode, body)
	}
	var got gen.NFProfile
	_ = json.NewDecoder(resp.Body).Decode(&got)
	_ = resp.Body.Close()
	if uuid.UUID(got.NfInstanceId) != id {
		t.Fatalf("peer returned id %s, want %s", uuid.UUID(got.NfInstanceId), id)
	}
}

func TestNRF_Discover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	app, stop := startNRF(t, dsn)
	defer stop()

	base := "http://" + app.SBIAddr()

	// Register one AUSF with a service-name and S-NSSAI, one bare
	// AUSF, plus an AMF. SearchNFInstances with service-names filter
	// must return only the first AUSF; with snssais filter must
	// return only the first AUSF; with no extra filters returns both.
	ausfWithSvc := uuid.New()
	pSvc := buildSampleProfile(ausfWithSvc, "AUSF")
	sd := "010203"
	snssais := common.SnssaiList{{Sst: 1, Sd: &sd}}
	pSvc.SNssais = &snssais
	pSvc.NfServices = &[]gen.NFService{
		{
			ServiceInstanceId: "ausf-auth-0",
			ServiceName:       "nausf-auth",
			Versions:          []gen.NFServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.3.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		},
	}
	resp := putProfile(t, base, ausfWithSvc, pSvc)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT ausfWithSvc status=%d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()

	ausfBare := uuid.New()
	resp = putProfile(t, base, ausfBare, buildSampleProfile(ausfBare, "AUSF"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT ausfBare status=%d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()

	amf := uuid.New()
	resp = putProfile(t, base, amf, buildSampleProfile(amf, "AMF"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT amf status=%d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 1. Discover AUSFs (no narrowing) — expect 2.
	resp, err := http.Get(base + "/nnrf-disc/v1/nf-instances?target-nf-type=AUSF&requester-nf-type=AMF")
	if err != nil {
		t.Fatalf("discover all AUSFs: %v", err)
	}
	var sr struct {
		ValidityPeriod int             `json:"validityPeriod"`
		NfInstances    []gen.NFProfile `json:"nfInstances"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sr)
	_ = resp.Body.Close()
	if len(sr.NfInstances) != 2 {
		t.Fatalf("discover all AUSFs returned %d, want 2", len(sr.NfInstances))
	}
	if sr.ValidityPeriod <= 0 {
		t.Fatalf("validityPeriod = %d, want > 0", sr.ValidityPeriod)
	}

	// 2. Narrow by service-names — expect 1 (the one with nausf-auth).
	resp, err = http.Get(base + "/nnrf-disc/v1/nf-instances?target-nf-type=AUSF&requester-nf-type=AMF&service-names=nausf-auth")
	if err != nil {
		t.Fatalf("discover by service: %v", err)
	}
	_ = json.NewDecoder(resp.Body).Decode(&sr)
	_ = resp.Body.Close()
	if len(sr.NfInstances) != 1 {
		t.Fatalf("discover by service returned %d, want 1", len(sr.NfInstances))
	}
	if uuid.UUID(sr.NfInstances[0].NfInstanceId) != ausfWithSvc {
		t.Fatalf("discovered wrong AUSF: %s, want %s",
			uuid.UUID(sr.NfInstances[0].NfInstanceId), ausfWithSvc)
	}

	// 3. Missing mandatory target-nf-type → 400.
	resp, err = http.Get(base + "/nnrf-disc/v1/nf-instances?requester-nf-type=AMF")
	if err != nil {
		t.Fatalf("discover w/o target-nf-type: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing-target status=%d, want 400", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

func readAll(resp *http.Response) (string, error) {
	defer resp.Body.Close()
	buf := make([]byte, 1024)
	n, _ := resp.Body.Read(buf)
	return string(buf[:n]), nil
}
