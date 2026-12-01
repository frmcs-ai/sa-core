// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package udsf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudsf_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/store"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

func startValkey(t *testing.T, ctx context.Context) (endpoint string, teardown func()) {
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
		t.Skipf("skip: cannot start valkey (Docker?): %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "6379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

// startApp builds the UDSF app pointing at the given Valkey, binds
// ":0" on every HTTP port, starts the lifecycle, and waits for
// /readyz to return 200 before returning. The returned cancel
// triggers shutdown; the returned done channel surfaces Run's exit
// error.
func startApp(t *testing.T, valkeyEndpoint string) (app *udsf.App, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cfg := udsf.Config{
		Valkey: store.Config{
			Endpoint:    valkeyEndpoint,
			DialTimeout: 3 * time.Second,
			ReadTimeout: 3 * time.Second,
		},
		SBIAddr:     "127.0.0.1:0",
		ProbeAddr:   "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	}
	a, err := udsf.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, can := context.WithCancel(context.Background())
	exit := make(chan error, 1)
	go func() { exit <- a.Run(ctx) }()

	// Wait for readiness — /readyz returns 200 once Valkey check passes.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + a.ProbeAddr() + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return a, can, exit
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	can()
	<-exit
	t.Fatal("UDSF never became ready within 20s")
	return nil, nil, nil
}

func recordBodyJSON(t *testing.T, body []byte) []byte {
	t.Helper()
	rb := gen.RecordBody{Record: gen.Record{
		Meta:   gen.RecordMeta{},
		Blocks: &[]gen.Block{{Value: append([]byte(nil), body...)}},
	}}
	b, err := json.Marshal(rb)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func putURL(addr, realm, storage, recordID string) string {
	return fmt.Sprintf("http://%s/nudsf-dr/v1/%s/%s/records/%s", addr, realm, storage, recordID)
}

func TestUDSFEndToEnd_PutGetDelete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, ep)
	defer func() {
		shutdown()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run returned: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Run did not return after shutdown")
		}
	}()

	url := putURL(app.SBIAddr(), "amf", "ue-ctx", "supi-001010000000001")

	// PUT — should return 201 Created with Location.
	body := recordBodyJSON(t, []byte(`{"supi":"imsi-001010000000001","amf-ctx":"x"}`))
	req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT status=%d, want 201", resp.StatusCode)
	}

	// GET — should return the same bytes back through the Block.value
	// base64 round-trip.
	getResp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", getResp.StatusCode)
	}
	var rb gen.RecordBody
	if err := json.NewDecoder(getResp.Body).Decode(&rb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rb.Record.Blocks == nil || len(*rb.Record.Blocks) != 1 {
		t.Fatal("expected one block")
	}
	got := (*rb.Record.Blocks)[0].Value
	want := []byte(`{"supi":"imsi-001010000000001","amf-ctx":"x"}`)
	if !bytes.Equal(got, want) {
		t.Errorf("body=%q, want %q", got, want)
	}

	// DELETE — 204.
	delReq, _ := http.NewRequest(http.MethodDelete, url, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE status=%d, want 204", delResp.StatusCode)
	}

	// GET again — 404 ProblemDetails with cause=RECORD_NOT_FOUND.
	missingResp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET after DELETE: %v", err)
	}
	defer missingResp.Body.Close()
	if missingResp.StatusCode != http.StatusNotFound {
		t.Errorf("GET after DELETE status=%d, want 404", missingResp.StatusCode)
	}
	pdRaw, _ := io.ReadAll(missingResp.Body)
	var pd struct {
		Cause string `json:"cause"`
	}
	_ = json.Unmarshal(pdRaw, &pd)
	if pd.Cause != "RECORD_NOT_FOUND" {
		t.Errorf("cause=%q, want RECORD_NOT_FOUND", pd.Cause)
	}
}

func TestUDSFEndToEnd_Probes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, ep)
	defer func() { shutdown(); <-done }()

	// Liveness: always 200.
	lresp, err := http.Get("http://" + app.ProbeAddr() + "/healthz")
	if err != nil {
		t.Fatalf("liveness GET: %v", err)
	}
	_ = lresp.Body.Close()
	if lresp.StatusCode != http.StatusOK {
		t.Errorf("/healthz status=%d, want 200", lresp.StatusCode)
	}

	// Readiness: 200 with valkey check passing.
	rresp, err := http.Get("http://" + app.ProbeAddr() + "/readyz")
	if err != nil {
		t.Fatalf("readiness GET: %v", err)
	}
	defer rresp.Body.Close()
	if rresp.StatusCode != http.StatusOK {
		t.Errorf("/readyz status=%d, want 200", rresp.StatusCode)
	}
	body, _ := io.ReadAll(rresp.Body)
	if !bytes.Contains(body, []byte(`"valkey"`)) {
		t.Errorf("/readyz body should mention valkey check, got %q", body)
	}

	// Metrics: returns Prometheus text format.
	mresp, err := http.Get("http://" + app.MetricsAddr() + "/metrics")
	if err != nil {
		t.Fatalf("metrics GET: %v", err)
	}
	defer mresp.Body.Close()
	if mresp.StatusCode != http.StatusOK {
		t.Errorf("/metrics status=%d, want 200", mresp.StatusCode)
	}
	mbody, _ := io.ReadAll(mresp.Body)
	if !bytes.Contains(mbody, []byte("go_goroutines")) {
		t.Error("/metrics should expose go-runtime collector")
	}
}

// TestUDSFEndToEnd_ViaSubstrateClient drives the running UDSF NF
// through platform/state.Client — proving that the substrate's
// client and the NF's server agree on the wire format. This is the
// test the Phase-2 reconciliation was about.
func TestUDSFEndToEnd_ViaSubstrateClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, ep)
	defer func() { shutdown(); <-done }()

	// Build a platform/state.Client pointing at the UDSF SBI endpoint.
	cli, err := state.New(state.Config{
		Endpoint:        "http://" + app.SBIAddr(),
		APIVersion:      "v1",
		RequestTimeout:  5 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	defer func() { _ = cli.Stop(ctx) }()

	const (
		realm   = "amf"
		storage = "ue-ctx"
		rid     = "supi-001010000000001"
	)
	payload := []byte(`{"supi":"imsi-001010000000001","amf-ctx":"opaque-blob"}`)
	put := state.Record{
		Body:        payload,
		ContentType: "application/json",
		Tags:        map[string][]string{"nf": {"amf"}},
		SchemaID:    "amf-ue-ctx-v1",
	}

	// PUT
	if err := cli.PutRecord(ctx, realm, storage, rid, put); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}

	// GET — full Record round-trips through Nudsf wire format.
	got, err := cli.GetRecord(ctx, realm, storage, rid)
	if err != nil {
		t.Fatalf("GetRecord: %v", err)
	}
	if !bytes.Equal(got.Body, payload) {
		t.Errorf("Body=%q, want %q", got.Body, payload)
	}
	if got.ContentType != "application/json" {
		t.Errorf("ContentType=%q, want application/json", got.ContentType)
	}
	if got.SchemaID != "amf-ue-ctx-v1" {
		t.Errorf("SchemaID=%q, want amf-ue-ctx-v1", got.SchemaID)
	}
	if v := got.Tags["nf"]; len(v) != 1 || v[0] != "amf" {
		t.Errorf("Tags[nf]=%v, want [amf]", v)
	}

	// DELETE
	if err := cli.DeleteRecord(ctx, realm, storage, rid); err != nil {
		t.Fatalf("DeleteRecord: %v", err)
	}

	// GET after DELETE — sentinel.
	if _, err := cli.GetRecord(ctx, realm, storage, rid); !errors.Is(err, state.ErrNotFound) {
		t.Errorf("GetRecord after Delete=%v, want ErrNotFound", err)
	}

	// DELETE on missing — idempotent: client treats 404 as success.
	if err := cli.DeleteRecord(ctx, realm, storage, rid); err != nil {
		t.Errorf("idempotent DeleteRecord: %v", err)
	}
}

func TestUDSFEndToEnd_NewFailsOnUnreachableValkey(t *testing.T) {
	cfg := udsf.Config{
		Valkey: store.Config{
			Endpoint:    "127.0.0.1:1", // closed
			DialTimeout: 200 * time.Millisecond,
			ReadTimeout: 200 * time.Millisecond,
		},
		SBIAddr:     "127.0.0.1:0",
		ProbeAddr:   "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	}
	a, err := udsf.New(cfg)
	if err != nil {
		// New currently builds without dialing — failure happens at Run.
		// Either branch (build-time or run-time fail) is acceptable.
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = a.Run(ctx)
	if err == nil {
		t.Error("Run should fail when Valkey is unreachable")
	}
	if !errors.Is(err, context.DeadlineExceeded) && err == nil {
		t.Errorf("unexpected nil err: %v", err)
	}
}
