// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package udm_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_ueau"
	"github.com/makemytechnology/mmt-studio-core/nf/udm"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/udr"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
)

func startPostgres(t *testing.T, ctx context.Context) (dsn string, teardown func()) {
	t.Helper()
	container, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_udm_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres (Docker?): %v", err)
	}
	dsn, err = container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("get DSN: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(container) }
}

func startUDR(t *testing.T, dsn string) (a *udr.App, shutdown context.CancelFunc, done <-chan error) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	cfg := udr.Config{
		DB: db.Config{
			DSN:               dsn,
			MaxConns:          4,
			MinConns:          1,
			ConnectTimeout:    5 * time.Second,
			HealthCheckPeriod: 5 * time.Second,
		},
		SBIAddr:     "127.0.0.1:0",
		ProbeAddr:   "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	}
	app, err := udr.New(cfg)
	if err != nil {
		t.Fatalf("udr.New: %v", err)
	}
	ctx, can := context.WithCancel(context.Background())
	exit := make(chan error, 1)
	go func() { exit <- app.Run(ctx) }()

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + app.ProbeAddr() + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return app, can, exit
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	can()
	<-exit
	t.Fatal("UDR never became ready")
	return nil, nil, nil
}

func startUDM(t *testing.T, udrEndpoint string) (a *udm.App, shutdown context.CancelFunc, done <-chan error) {
	t.Helper()
	cfg := udm.Config{
		UDR: client.Config{
			Endpoint:        udrEndpoint,
			ServingPLMN:     "00101",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		SBIAddr:     "127.0.0.1:0",
		ProbeAddr:   "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	}
	app, err := udm.New(cfg)
	if err != nil {
		t.Fatalf("udm.New: %v", err)
	}
	ctx, can := context.WithCancel(context.Background())
	exit := make(chan error, 1)
	go func() { exit <- app.Run(ctx) }()

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + app.ProbeAddr() + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return app, can, exit
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	can()
	<-exit
	t.Fatal("UDM never became ready")
	return nil, nil, nil
}

// TestUDM_EndToEnd runs the full substrate stack — Postgres + UDR +
// UDM — and verifies that POST GenerateAuthData produces a
// structurally-correct AV with the seeded AMF in AUTN, the SQN
// bumped and persisted, and KAUSF/XRES* of spec-mandated length.
//
// The byte-exact Milenage MAC-A verification happens in
// internal/auth/auth_test.go (where RAND is pinned to TS 35.207
// Test Set 1). Here, RAND is server-generated per spec, so MAC-A is
// non-deterministic.
func TestUDM_EndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	udrApp, shutUDR, doneUDR := startUDR(t, dsn)
	defer func() { shutUDR(); <-doneUDR }()

	// Seed AuthSub via raw SQL through the UDR's exposed pgx pool.
	// Going around the UDR's internal/store package because Go's
	// internal/ rule prohibits cross-package imports.
	const supi = "imsi-001010000000001"
	if _, err := udrApp.Pool().Pool().Exec(ctx, `
		INSERT INTO auth_subscription (
		  supi, authentication_method,
		  enc_permanent_key, enc_opc_key,
		  authentication_management_field, algorithm_id,
		  sqn_scheme, sqn
		) VALUES ($1,'5G_AKA',$2,$3,'b9b9','milenage','GENERAL',$4)`,
		supi,
		"465b5ce8b199b49faa5f0a2ee238a6bc", // TS 35.207 Test Set 1 K
		"cd63cb71954a9f4e48a5994e37a02baf", // TS 35.207 OPc
		"ff9bb4d0b606",                     // floor, will bump to Test Set 1 SQN
	); err != nil {
		t.Fatalf("seed: %v", err)
	}

	udmApp, shutUDM, doneUDM := startUDM(t, "http://"+udrApp.SBIAddr())
	defer func() { shutUDM(); <-doneUDM }()

	body, _ := json.Marshal(gen.AuthenticationInfoRequest{
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	resp, err := http.Post(
		"http://"+udmApp.SBIAddr()+"/"+supi+"/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body),
	)
	if err != nil {
		t.Fatalf("POST GenerateAuthData: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}

	var result gen.AuthenticationInfoResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result.AuthType != gen.AuthTypeN5GAKA {
		t.Errorf("authType=%q, want 5G_AKA", result.AuthType)
	}
	if result.AuthenticationVector == nil {
		t.Fatal("AV missing")
	}
	av := result.AuthenticationVector

	// AUTN[6:8] is AMF (spec-deterministic given the seeded AMF).
	if !bytes.Equal(av.Autn[6:8], mustHex(t, "b9b9")) {
		t.Errorf("AUTN[6:8] (AMF)=%x, want b9b9", av.Autn[6:8])
	}
	if len(av.Autn) != 16 {
		t.Errorf("AUTN len=%d, want 16", len(av.Autn))
	}
	if len(av.Rand) != 16 {
		t.Errorf("RAND len=%d, want 16", len(av.Rand))
	}
	if av.XresStar == nil || len(*av.XresStar) != 16 {
		t.Errorf("XRES* missing or wrong length: %v", av.XresStar)
	}
	if av.Kausf == nil || len(*av.Kausf) != 32 {
		t.Errorf("KAUSF missing or wrong length: %v", av.Kausf)
	}

	// And SQN floor was written back: should now be ff9bb4d0b607.
	var updatedSQN string
	if err := udrApp.Pool().Pool().QueryRow(ctx,
		"SELECT sqn FROM auth_subscription WHERE supi=$1", supi,
	).Scan(&updatedSQN); err != nil {
		t.Fatalf("post-mint SQN read: %v", err)
	}
	if updatedSQN != "FF9BB4D0B607" {
		t.Errorf("persisted SQN=%q, want FF9BB4D0B607", updatedSQN)
	}
}

func TestUDM_ConfirmAuth_E2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	udrApp, shutUDR, doneUDR := startUDR(t, dsn)
	defer func() { shutUDR(); <-doneUDR }()

	// The AuthEvent belongs to a subscriber — an unknown SUPI is 404
	// USER_NOT_FOUND (TS 29.503 Table 6.3.3.3.3.1-3) — so seed one.
	const supi = "imsi-001010000000001"
	if _, err := udrApp.Pool().Pool().Exec(ctx, `
		INSERT INTO auth_subscription (
		  supi, authentication_method,
		  enc_permanent_key, enc_opc_key,
		  authentication_management_field, algorithm_id,
		  sqn_scheme, sqn
		) VALUES ($1,'5G_AKA',$2,$3,'b9b9','milenage','GENERAL',$4)`,
		supi,
		"465b5ce8b199b49faa5f0a2ee238a6bc",
		"cd63cb71954a9f4e48a5994e37a02baf",
		"ff9bb4d0b606",
	); err != nil {
		t.Fatalf("seed: %v", err)
	}

	udmApp, shutUDM, doneUDM := startUDM(t, "http://"+udrApp.SBIAddr())
	defer func() { shutUDM(); <-doneUDM }()

	const snName = "5G:mnc012.mcc345.3gppnetwork.org"
	body, _ := json.Marshal(gen.AuthEvent{
		NfInstanceId:       uuid.MustParse("6c455a20-0000-4000-8000-000000000001"),
		AuthType:           gen.AuthTypeN5GAKA,
		Success:            true,
		ServingNetworkName: snName,
		TimeStamp:          time.Now().UTC(),
	})
	resp, err := http.Post(
		"http://"+udmApp.SBIAddr()+"/"+supi+"/auth-events",
		"application/json", bytes.NewReader(body),
	)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("status=%d, want 201", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc == "" {
		t.Error("201 must carry the Location of the created resource (TS 29.503 §5.4.2.3.2)")
	}

	// Stored → readable: the persisted AuthEvent comes back through
	// the real Nudm→Nudr storage path (UDR + Postgres, not a mock).
	udrCli, err := client.New(client.Config{
		Endpoint:       "http://" + udrApp.SBIAddr(),
		ServingPLMN:    "00101",
		RequestTimeout: 5 * time.Second,
		DialTimeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	if err := udrCli.Start(ctx); err != nil {
		t.Fatalf("udr client start: %v", err)
	}
	defer func() { _ = udrCli.Stop(ctx) }()
	raw, err := udrCli.GetAuthEvents(ctx, supi)
	if err != nil {
		t.Fatalf("GetAuthEvents: %v", err)
	}
	var events map[string]gen.AuthEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatalf("decode stored auth-events: %v", err)
	}
	stored, ok := events[snName]
	if !ok {
		t.Fatalf("no stored AuthEvent for %q in %s", snName, raw)
	}
	if !stored.Success || stored.AuthType != gen.AuthTypeN5GAKA {
		t.Errorf("stored AuthEvent = %+v, want success 5G_AKA", stored)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}
