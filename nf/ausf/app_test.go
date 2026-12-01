// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ausf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nausf_ueauthentication"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf"
	"github.com/makemytechnology/mmt-studio-core/nf/udm"
	"github.com/makemytechnology/mmt-studio-core/nf/udr"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	statepkg "github.com/makemytechnology/mmt-studio-core/platform/state"
)

func startPostgres(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	c, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_ausf_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres: %v", err)
	}
	dsn, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(c)
		t.Fatalf("dsn: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(c) }
}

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

// TestDataTier_EndToEnd5GAKA stands up the full data-tier stack:
//
//	Postgres ─── UDR ─── UDM ─── AUSF
//	Valkey ── UDSF ────────────── AUSF
//
// and runs a complete 5G-AKA flow:
//
//   - POST /ue-authentications → 201 UEAuthenticationCtx (RAND, AUTN, HXRES*)
//   - PUT  /ue-authentications/{supi}/5g-aka-confirmation with the correct
//     RES* (XRES* from the minted AV) → 200 AuthResult=AUTHENTICATION_SUCCESS,
//     KSEAF + SUPI in the response.
//
// To know the "correct" RES*, the test reads the AUSF's stored AuthCtx
// record from UDSF (the same record the PUT handler will consume),
// extracts XRES*, and plays it back as RES*. This stands in for the
// AMF/UE side which in production computes RES* via USIM Milenage F2.
func TestDataTier_EndToEnd5GAKA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	t.Setenv(db.MigrateDSNEnv, dsn)
	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()

	udrApp, err := udr.New(udr.Config{
		DB:          db.Config{DSN: dsn, MaxConns: 4, MinConns: 1, ConnectTimeout: 5 * time.Second, HealthCheckPeriod: 5 * time.Second},
		SBIAddr:     "127.0.0.1:0",
		ProbeAddr:   "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("udr.New: %v", err)
	}
	udrCtx, cancelUDR := context.WithCancel(context.Background())
	udrDone := make(chan error, 1)
	go func() { udrDone <- udrApp.Run(udrCtx) }()
	defer func() { cancelUDR(); <-udrDone }()
	waitReady(t, udrApp.ProbeAddr())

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
		"cd63cb71954a9f4e48a5994e37a02baf", // OPc
		"ff9bb4d0b606",                     // SQN floor
	); err != nil {
		t.Fatalf("seed: %v", err)
	}

	udmApp, err := udm.NewWithUDR("http://"+udrApp.SBIAddr(), "00101", "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udm.New: %v", err)
	}
	udmCtx, cancelUDM := context.WithCancel(context.Background())
	udmDone := make(chan error, 1)
	go func() { udmDone <- udmApp.Run(udmCtx) }()
	defer func() { cancelUDM(); <-udmDone }()
	waitReady(t, udmApp.ProbeAddr())

	udsfApp, err := udsf.NewWithValkey(valkeyEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.New: %v", err)
	}
	udsfCtx, cancelUDSF := context.WithCancel(context.Background())
	udsfDone := make(chan error, 1)
	go func() { udsfDone <- udsfApp.Run(udsfCtx) }()
	defer func() { cancelUDSF(); <-udsfDone }()
	waitReady(t, udsfApp.ProbeAddr())

	ausfApp, err := ausf.NewWithDeps(
		"http://"+udmApp.SBIAddr(),
		"http://"+udsfApp.SBIAddr(),
		"127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0",
	)
	if err != nil {
		t.Fatalf("ausf.New: %v", err)
	}
	ausfCtx, cancelAUSF := context.WithCancel(context.Background())
	ausfDone := make(chan error, 1)
	go func() { ausfDone <- ausfApp.Run(ausfCtx) }()
	defer func() { cancelAUSF(); <-ausfDone }()
	waitReady(t, ausfApp.ProbeAddr())

	// 1. POST /ue-authentications.
	postBody, _ := json.Marshal(gen.AuthenticationInfo{
		SupiOrSuci:         supi,
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	postResp, err := http.Post(
		"http://"+ausfApp.SBIAddr()+"/nausf-auth/v1/ue-authentications",
		"application/json", bytes.NewReader(postBody),
	)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer postResp.Body.Close()
	if postResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status=%d, want 201", postResp.StatusCode)
	}
	var authCtx gen.UEAuthenticationCtx
	if err := json.NewDecoder(postResp.Body).Decode(&authCtx); err != nil {
		t.Fatalf("decode UEAuthenticationCtx: %v", err)
	}
	if authCtx.N5gAuthData == nil {
		t.Fatal("5gAuthData missing — UDM never minted")
	}
	if len(authCtx.N5gAuthData.Rand) != 16 {
		t.Errorf("RAND len=%d, want 16", len(authCtx.N5gAuthData.Rand))
	}
	if len(authCtx.N5gAuthData.Autn) != 16 {
		t.Errorf("AUTN len=%d, want 16", len(authCtx.N5gAuthData.Autn))
	}
	if len(authCtx.N5gAuthData.HxresStar) != 16 {
		t.Errorf("HXRES* len=%d, want 16", len(authCtx.N5gAuthData.HxresStar))
	}

	// 2. Read AuthCtx record back through UDSF — it carries XRES*.
	udsfClient, err := statepkg.New(statepkg.Config{
		Endpoint:        "http://" + udsfApp.SBIAddr(),
		APIVersion:      "v1",
		RequestTimeout:  3 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("udsf client: %v", err)
	}
	if err := udsfClient.Start(ctx); err != nil {
		t.Fatalf("udsf client Start: %v", err)
	}
	defer func() { _ = udsfClient.Stop(ctx) }()

	rec, err := udsfClient.GetRecord(ctx, "ausf", "auth-ctx", supi)
	if err != nil {
		t.Fatalf("read AuthCtx: %v", err)
	}
	var ctxRec struct {
		XresStar []byte `json:"xresStar"`
	}
	if err := json.Unmarshal(rec.Body, &ctxRec); err != nil {
		t.Fatalf("decode AuthCtx body: %v", err)
	}
	if len(ctxRec.XresStar) != 16 {
		t.Fatalf("XRES* len=%d, want 16", len(ctxRec.XresStar))
	}

	// 3. PUT /5g-aka-confirmation with the recovered RES*.
	confBody, _ := json.Marshal(gen.ConfirmationData{ResStar: &ctxRec.XresStar})
	confReq, _ := http.NewRequest(http.MethodPut,
		"http://"+ausfApp.SBIAddr()+"/nausf-auth/v1/ue-authentications/"+supi+"/5g-aka-confirmation",
		bytes.NewReader(confBody))
	confReq.Header.Set("Content-Type", "application/json")
	confResp, err := http.DefaultClient.Do(confReq)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	defer confResp.Body.Close()
	if confResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status=%d, want 200", confResp.StatusCode)
	}
	var out gen.ConfirmationDataResponse
	if err := json.NewDecoder(confResp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.AuthResult != gen.AUTHENTICATIONSUCCESS {
		t.Errorf("authResult=%q, want AUTHENTICATION_SUCCESS", out.AuthResult)
	}
	if out.Supi == nil || string(*out.Supi) != supi {
		t.Errorf("SUPI=%v, want %q", out.Supi, supi)
	}
	if out.Kseaf == nil || len(*out.Kseaf) != 32 {
		t.Errorf("KSEAF missing or wrong length")
	}

	if _, err := udsfClient.GetRecord(ctx, "ausf", "auth-ctx", supi); err == nil {
		t.Error("AuthCtx should have been deleted after success")
	}
}

// The "PUT with unknown auth context → 404" case is covered by the
// unit test (TestPutAuthConfirmation_ContextNotFound) with mocked UDM
// + state. We don't repeat it as a containerised e2e because AUSF's
// readiness gate includes the UDM probe, which would force us to spin
// up either a real UDM or an httptest stub just to satisfy startup.
