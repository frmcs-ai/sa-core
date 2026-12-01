// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// heartbeat_test.go — NF Heart-Beat supervision (TS 29.510 §5.2.2.3.2):
// interval grant on registration, expiry → SUSPENDED, discovery
// exclusion, and recovery back to REGISTERED.
package nrf_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/heartbeat"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/store"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
)

func startEtcd(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		// gcr.io/etcd-development is the upstream-published etcd
		// dev image (same as the AMF suite).
		Image:        "gcr.io/etcd-development/etcd:v3.5.16",
		ExposedPorts: []string{"2379/tcp"},
		Cmd: []string{
			"/usr/local/bin/etcd",
			"--listen-client-urls=http://0.0.0.0:2379",
			"--advertise-client-urls=http://0.0.0.0:2379",
		},
		WaitingFor: wait.ForLog("ready to serve client requests").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req, Started: true,
	})
	if err != nil {
		t.Skipf("skip: cannot start etcd (Docker?): %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "2379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

// startNRFWithEtcd brings up an NRF with heart-beat supervision wired.
func startNRFWithEtcd(t *testing.T, dsn, etcdEndpoint, prefix string) (*nrf.App, func()) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	app, err := nrf.New(nrf.Config{
		DB: db.Config{
			DSN:               dsn,
			MaxConns:          4,
			MinConns:          1,
			ConnectTimeout:    5 * time.Second,
			HealthCheckPeriod: 5 * time.Second,
		},
		SBIAddr:                  "127.0.0.1:0",
		ProbeAddr:                "127.0.0.1:0",
		MetricsAddr:              "127.0.0.1:0",
		DiscoveryValiditySeconds: 60,
		DiscoveryCacheTTL:        5 * time.Second,
		Etcd: leader.Config{
			Endpoints:        []string{etcdEndpoint},
			DialTimeout:      5 * time.Second,
			SessionTTL:       5,
			OperationTimeout: 3 * time.Second,
		},
		// Per-test prefix so parallel runs don't collide on the same
		// etcd timer keyspace.
		SchedulerPrefix: prefix,
	})
	if err != nil {
		t.Fatalf("nrf.New: %v", err)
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
				return app, func() { cancel(); <-done }
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatal("NRF (etcd) never became ready")
	return nil, nil
}

// fetchStatus GETs the profile and returns its nfStatus.
func fetchStatus(t *testing.T, base string, id uuid.UUID) gen.NFStatus {
	t.Helper()
	resp := getProfile(t, base, id)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", resp.StatusCode)
	}
	var p gen.NFProfile
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatalf("decode profile: %v", err)
	}
	return p.NfStatus
}

// waitStatus polls until the profile reaches want or the timeout hits.
func waitStatus(t *testing.T, base string, id uuid.UUID, want gen.NFStatus, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var got gen.NFStatus
	for time.Now().Before(deadline) {
		got = fetchStatus(t, base, id)
		if got == want {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("nfStatus = %q after %v, want %q", got, timeout, want)
}

// discoverCount runs SearchNFInstances and returns the hit count.
func discoverCount(t *testing.T, base, targetNfType string) int {
	t.Helper()
	resp, err := http.Get(base + "/nnrf-disc/v1/nf-instances?target-nf-type=" + targetNfType + "&requester-nf-type=AMF")
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discover status=%d, want 200", resp.StatusCode)
	}
	var sr struct {
		NfInstances []gen.NFProfile `json:"nfInstances"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sr)
	return len(sr.NfInstances)
}

// TestNRF_HeartbeatGrant — TS 29.510 §5.2.2.3.2: the interval "is
// returned by the NRF to the NF Service Consumer as a result of a
// successful registration". In-bounds proposals are accepted; absent
// or out-of-bounds proposals get the NRF's preconfigured value
// (TS 29.510 §6.1.6.2.2). No etcd — granting works without
// supervision.
func TestNRF_HeartbeatGrant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	app, stop := startNRF(t, dsn)
	defer stop()
	base := "http://" + app.SBIAddr()

	register := func(proposed *int) gen.NFProfile {
		t.Helper()
		id := uuid.New()
		p := buildSampleProfile(id, "AUSF")
		p.HeartBeatTimer = proposed
		resp := putProfile(t, base, id, p)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("PUT status=%d, want 201", resp.StatusCode)
		}
		var got gen.NFProfile
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatalf("decode register response: %v", err)
		}
		return got
	}

	// 1. Proposed 30s — in bounds, accepted verbatim.
	proposed := 30
	got := register(&proposed)
	if got.HeartBeatTimer == nil || *got.HeartBeatTimer != 30 {
		t.Fatalf("accepted grant = %v, want 30", got.HeartBeatTimer)
	}

	// 2. No proposal — NRF preconfigured default (10s,
	//    timers.NFHeartbeatDefault).
	got = register(nil)
	if got.HeartBeatTimer == nil || *got.HeartBeatTimer != 10 {
		t.Fatalf("default grant = %v, want 10", got.HeartBeatTimer)
	}

	// 3. Out-of-bounds proposal (0) — overridden with the default.
	zero := 0
	got = register(&zero)
	if got.HeartBeatTimer == nil || *got.HeartBeatTimer != 10 {
		t.Fatalf("out-of-bounds grant = %v, want 10", got.HeartBeatTimer)
	}

	// 4. The granted interval is persisted with the profile.
	resp := getProfile(t, base, uuid.UUID(got.NfInstanceId))
	var stored gen.NFProfile
	_ = json.NewDecoder(resp.Body).Decode(&stored)
	_ = resp.Body.Close()
	if stored.HeartBeatTimer == nil || *stored.HeartBeatTimer != 10 {
		t.Fatalf("persisted grant = %v, want 10", stored.HeartBeatTimer)
	}
}

// TestNRF_HeartbeatSupervision is the end-to-end expiry path: an NF
// granted a 1s interval that keeps heart-beating stays REGISTERED
// (PATCH re-arms the timer); once it stops, the NRF flips it to
// SUSPENDED after interval × miss-factor; a subsequent heartbeat
// revives it to REGISTERED and re-arms — so silence suspends it again.
func TestNRF_HeartbeatSupervision(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	etcdEP, downEtcd := startEtcd(t, ctx)
	defer downEtcd()
	app, stop := startNRFWithEtcd(t, dsn, etcdEP, "/mmt/nrf-test-supervision/timers/")
	defer stop()
	base := "http://" + app.SBIAddr()

	id := uuid.New()
	p := buildSampleProfile(id, "PCF")
	one := 1 // granted verbatim → SUSPENDED deadline = 3s
	p.HeartBeatTimer = &one
	resp := putProfile(t, base, id, p)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT status=%d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 1. Heart-beat every second for 5s — each PATCH re-arms, so the
	//    profile must outlive the 3s deadline.
	for i := 0; i < 5; i++ {
		time.Sleep(1 * time.Second)
		hb := patchProfile(t, base, id, []gen.PatchItem{{Op: "replace", Path: "/nfStatus", Value: "REGISTERED"}})
		if hb.StatusCode != http.StatusNoContent {
			t.Fatalf("heartbeat PATCH status=%d, want 204", hb.StatusCode)
		}
		_ = hb.Body.Close()
	}
	if got := fetchStatus(t, base, id); got != "REGISTERED" {
		t.Fatalf("status after live heart-beats = %q, want REGISTERED", got)
	}

	// 2. Go silent — supervision must flip the profile to SUSPENDED.
	waitStatus(t, base, id, "SUSPENDED", 15*time.Second)

	// 3. SUSPENDED profiles are excluded from NFDiscovery
	//    (TS 29.510 §5.2.2.3.2: "can no longer be discovered").
	if n := discoverCount(t, base, "PCF"); n != 0 {
		t.Fatalf("discovery returned %d SUSPENDED PCFs, want 0", n)
	}

	// 4. Recovery: a heartbeat returns the NF to REGISTERED
	//    (TS 29.510 §6.1.6.3.7) and it is discoverable again.
	hb := patchProfile(t, base, id, []gen.PatchItem{{Op: "test", Path: "/nfStatus", Value: "REGISTERED"}})
	if hb.StatusCode != http.StatusNoContent {
		t.Fatalf("recovery PATCH status=%d, want 204", hb.StatusCode)
	}
	_ = hb.Body.Close()
	if got := fetchStatus(t, base, id); got != "REGISTERED" {
		t.Fatalf("status after recovery heartbeat = %q, want REGISTERED", got)
	}
	if n := discoverCount(t, base, "PCF"); n != 1 {
		t.Fatalf("discovery returned %d recovered PCFs, want 1", n)
	}

	// 5. Recovery re-armed the timer: silence suspends it again.
	waitStatus(t, base, id, "SUSPENDED", 15*time.Second)
}

// TestNRF_SupervisorFireGuards drives the fire handler directly (no
// etcd) to pin the race guards: a fire racing a just-landed heartbeat
// must not suspend; a genuinely stale profile must; a repeat fire is
// idempotent.
func TestNRF_SupervisorFireGuards(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	app, stop := startNRF(t, dsn)
	defer stop()
	base := "http://" + app.SBIAddr()

	st := store.NewPostgres(app.Pool())
	sup := heartbeat.New(st, 0, nil)

	id := uuid.New()
	resp := putProfile(t, base, id, buildSampleProfile(id, "UPF"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT status=%d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 1. Fire with a fresh last_heartbeat_at — the DB re-check must
	//    refuse to suspend (heartbeat landed "just before" the fire).
	sup.HandleFire(ctx, id.String(), fsm.Event{})
	if got := fetchStatus(t, base, id); got != "REGISTERED" {
		t.Fatalf("status after fresh fire = %q, want REGISTERED", got)
	}

	// 2. Backdate the heartbeat past interval × miss-factor and fire
	//    again — now the profile is genuinely stale → SUSPENDED.
	if _, err := app.Pool().Pool().Exec(ctx,
		`UPDATE nf_profile SET last_heartbeat_at = NOW() - INTERVAL '1 hour' WHERE nf_instance_id = $1`,
		id); err != nil {
		t.Fatalf("backdate heartbeat: %v", err)
	}
	sup.HandleFire(ctx, id.String(), fsm.Event{})
	if got := fetchStatus(t, base, id); got != "SUSPENDED" {
		t.Fatalf("status after stale fire = %q, want SUSPENDED", got)
	}

	// 3. Stale fire replay — idempotent, still SUSPENDED, no error.
	sup.HandleFire(ctx, id.String(), fsm.Event{})
	if got := fetchStatus(t, base, id); got != "SUSPENDED" {
		t.Fatalf("status after replayed fire = %q, want SUSPENDED", got)
	}

	// 4. SUSPENDED profiles are invisible to discovery; a heartbeat
	//    revives to REGISTERED (TS 29.510 §6.1.6.3.7) and restores
	//    discoverability.
	if n := discoverCount(t, base, "UPF"); n != 0 {
		t.Fatalf("discovery returned %d SUSPENDED UPFs, want 0", n)
	}
	hb := patchProfile(t, base, id, []gen.PatchItem{{Op: "test", Path: "/nfStatus", Value: "REGISTERED"}})
	if hb.StatusCode != http.StatusNoContent {
		t.Fatalf("recovery PATCH status=%d, want 204", hb.StatusCode)
	}
	_ = hb.Body.Close()
	if got := fetchStatus(t, base, id); got != "REGISTERED" {
		t.Fatalf("status after recovery = %q, want REGISTERED", got)
	}
	if n := discoverCount(t, base, "UPF"); n != 1 {
		t.Fatalf("discovery returned %d recovered UPFs, want 1", n)
	}
}
