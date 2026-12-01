// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/amf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	amfngap "github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf"
	"github.com/makemytechnology/mmt-studio-core/nf/udm"
	"github.com/makemytechnology/mmt-studio-core/nf/udr"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// --- container helpers (postgres + etcd) ---

func startPostgres(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	container, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_amf_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		// WithWaitStrategy alone hard-caps at 60s regardless of the
		// inner strategy's WithStartupTimeout. WithWaitStrategyAndDeadline
		// lifts the cap to 300s for slow Docker hosts.
		testcontainers.WithWaitStrategyAndDeadline(300*time.Second,
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(300*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres (Docker?): %v", err)
	}
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("DSN: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(container) }
}

func startEtcd(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		// gcr.io/etcd-development is the upstream-published etcd
		// dev image; bitnami's tag manifest disappeared 2026-05-25.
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

// startUDRApp brings up the in-process UDR.
func startUDRApp(t *testing.T, dsn string) (*udr.App, func()) {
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
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// startUDMApp brings up the in-process UDM.
func startUDMApp(t *testing.T, udrURL string) (*udm.App, func()) {
	t.Helper()
	app, err := udm.NewWithUDR(udrURL, "00101", "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udm.NewWithUDR: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// startAUSFApp brings up the in-process AUSF.
func startAUSFApp(t *testing.T, udmURL, udsfURL string) (*ausf.App, func()) {
	t.Helper()
	app, err := ausf.NewWithDeps(udmURL, udsfURL, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ausf.NewWithDeps: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// startAMFWithAUSF brings up an AMF wired with etcd + scheduler + Nausf.
func startAMFWithAUSF(t *testing.T, udsfURL, etcdEndpoint, ausfURL, amfName string) (*amf.App, func()) {
	t.Helper()
	cfg := amf.Config{
		UDSF: state.Config{
			Endpoint:        udsfURL,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		Etcd: leader.Config{
			Endpoints:        []string{etcdEndpoint},
			DialTimeout:      5 * time.Second,
			SessionTTL:       5,
			OperationTimeout: 3 * time.Second,
		},
		NfInstanceId:                    uuid.New(),
		NGAPAddr:                        "127.0.0.1:0",
		NGAPTransport:                   "tcp", // Explicit in-process test transport.
		ProbeAddr:                       "127.0.0.1:0",
		MetricsAddr:                     "127.0.0.1:0",
		Identity:                        defaultIdentity(amfName),
		AUSFEndpoint:                    ausfURL,
		ServingNetworkName:              "5G:mnc839.mcc202.3gppnetwork.org",
		ABBA:                            []byte{0x00, 0x00},
		NASIntegrityAlgorithmPreference: []uint8{gmm.AlgIDNIA2},
		NASCipheringAlgorithmPreference: []uint8{gmm.AlgIDNEA2},
		// Use a per-test scheduler prefix so parallel runs don't
		// collide on the same etcd timer keyspace.
		SchedulerPrefix: "/mmt/amf-test-" + amfName + "/timers/",
	}
	app, err := amf.New(cfg)
	if err != nil {
		t.Fatalf("amf.New: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	waitReady(t, app.ProbeAddr())
	var once sync.Once
	return app, func() {
		once.Do(func() { cancel(); <-done })
	}
}

func waitReady(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("readyz never returned 200 from %s", addr)
}

// seedSubscriber inserts a 5G_AKA subscriber into the UDR's
// auth_subscription table using TS 35.207 Test Set 1 keys (the same
// vectors the UDM end-to-end test uses).
func seedSubscriber(t *testing.T, udrApp *udr.App, supi string) (k, opc []byte) {
	t.Helper()
	const (
		kHex   = "465b5ce8b199b49faa5f0a2ee238a6bc"
		opcHex = "cd63cb71954a9f4e48a5994e37a02baf"
	)
	if _, err := udrApp.Pool().Pool().Exec(context.Background(), `
        INSERT INTO auth_subscription (
          supi, authentication_method,
          enc_permanent_key, enc_opc_key,
          authentication_management_field, algorithm_id,
          sqn_scheme, sqn
        ) VALUES ($1,'5G_AKA',$2,$3,'b9b9','milenage','GENERAL',$4)`,
		supi, kHex, opcHex, "ff9bb4d0b606"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Sanity: read it straight back through the same pool to detect
	// a silent insert that didn't land (e.g. open-tx).
	var got string
	if err := udrApp.Pool().Pool().QueryRow(context.Background(),
		`SELECT supi FROM auth_subscription WHERE supi=$1`, supi).Scan(&got); err != nil {
		t.Fatalf("seed verify: %v", err)
	}
	if got != supi {
		t.Fatalf("seed verify: SUPI %q != %q", got, supi)
	}
	// Also verify the seed is visible via UDR HTTP (the path UDM uses).
	// The UDR mounts the gen-server at "/", so paths are bare (no
	// "/nudr-dr/v2" prefix — that's only in the OpenAPI server URL
	// the gen CLIENT prepends, and UDM passes its endpoint without
	// the prefix).
	resp, err := http.Get("http://" + udrApp.SBIAddr() +
		"/subscription-data/" + supi + "/authentication-data/authentication-subscription")
	if err != nil {
		t.Fatalf("UDR HTTP probe: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("UDR HTTP probe: status=%d, want 200", resp.StatusCode)
	}
	k = mustHex(t, kHex)
	opc = mustHex(t, opcHex)
	return k, opc
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	out, err := hexDecode(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return out
}

func hexDecode(s string) ([]byte, error) {
	// Tiny inline hex.DecodeString — package-test helpers are in
	// app_test.go and this file deliberately avoids re-importing the
	// std hex package for the rest of the file.
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd-length hex")
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		hi, err := hexNibble(s[i])
		if err != nil {
			return nil, err
		}
		lo, err := hexNibble(s[i+1])
		if err != nil {
			return nil, err
		}
		out[i/2] = (hi << 4) | lo
	}
	return out, nil
}

func hexNibble(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, fmt.Errorf("invalid hex char %c", c)
}

// --- the test ---

func TestAMF_FiveGAKA_FullAuth(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	defer cancel()

	// Stack-up: postgres → UDR(seeded) → Valkey → UDSF → UDM → AUSF
	// → etcd → AMF (wired with Nausf + scheduler).
	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	udrApp, stopUDR := startUDRApp(t, dsn)
	defer stopUDR()

	const supi = "imsi-202839000000001"
	k, opc := seedSubscriber(t, udrApp, supi)

	vk, downVK := startValkey(t, ctx)
	defer downVK()
	udsfURL, stopUDSF := startUDSF(t, vk)
	defer stopUDSF()

	udmApp, stopUDM := startUDMApp(t, "http://"+udrApp.SBIAddr())
	defer stopUDM()
	ausfApp, stopAUSF := startAUSFApp(t, "http://"+udmApp.SBIAddr(), udsfURL)
	defer stopAUSF()

	// Bisect: probe UDM directly with the same SUPI the AMF will
	// derive. If this 200s, AMF-side SUCI parsing is the bug; if
	// 4xx, UDM→UDR plumbing is the bug.
	probeBody := []byte(`{"servingNetworkName":"5G:mnc839.mcc202.3gppnetwork.org"}`)
	probeURL := "http://" + udmApp.SBIAddr() + "/" + supi + "/security-information/generate-auth-data"
	probeResp, err := http.Post(probeURL, "application/json", bytes.NewReader(probeBody))
	if err != nil {
		t.Fatalf("UDM probe: %v", err)
	}
	probeBytes, _ := io.ReadAll(probeResp.Body)
	_ = probeResp.Body.Close()
	if probeResp.StatusCode != http.StatusOK {
		t.Logf("UDM probe URL: %s", probeURL)
		t.Fatalf("UDM probe: status=%d body=%s", probeResp.StatusCode, string(probeBytes))
	}

	etcdEP, downEtcd := startEtcd(t, ctx)
	defer downEtcd()

	amfApp, stopAMF := startAMFWithAUSF(t, udsfURL, etcdEP, "http://"+ausfApp.SBIAddr(), "amf-5gaka")
	defer stopAMF()

	// Stub gNB connection + NG Setup.
	gnb, err := amfngap.DialTCP(amfApp.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer gnb.Close()
	ngSetup := buildNGSetupRequestPDU(t, "abcdef02", "stub-gnb-5gaka", "02f839", []byte{0x00, 0x00, 0x01})
	if err := gnb.Send(ngSetup, 0); err != nil {
		t.Fatalf("ng-setup send: %v", err)
	}
	if _, _, err := gnb.Recv(); err != nil {
		t.Fatalf("ng-setup recv: %v", err)
	}

	// Build a null-scheme SUCI carrying SUPI = imsi-202839000000001.
	// SUCI bytes:
	//   0x01                     type=SUCI / supiFormat=IMSI
	//   0x20 0x28 0x93           MCC=202 MNC=839 (BCD: 20 28 93 — see below)
	//   0x00 0xf0                Routing Indicator = "0"
	//   0x00                     Protection Scheme = null
	//   0x00                     Home Network Public Key ID
	//   0x00 0x00 0x00 0x00 0x10 MSIN = 000000001 (9 BCD digits + half-pad)
	// PLMN BCD encoding (TS 24.008 §10.5.1.3):
	//   MCC=202 → octet1 = D2|D1 = 0x02 | 0x20 << 4? Let me work this out.
	//
	// Per TS 24.008 §10.5.1.3:
	//   Octet 1: MCC digit 2 (high nibble) | MCC digit 1 (low nibble)
	//   Octet 2: MNC digit 3 (high nibble) | MCC digit 3 (low nibble)
	//   Octet 3: MNC digit 2 (high nibble) | MNC digit 1 (low nibble)
	// 2-digit MNC: high nibble of octet 2 = 0xF.
	//
	// For MCC=202 MNC=839 (3-digit MNC):
	//   octet1: digit2=0 << 4 | digit1=2 = 0x02
	//   octet2: digit3-MNC=8 << 4 | digit3-MCC=2 = 0x82
	//   octet3: digit2=3 << 4 | digit1=9 = wait, MNC digit1=8, digit2=3, digit3=9
	//
	// Re-checking: MNC "839" means digit1=8, digit2=3, digit3=9.
	//   octet2: 9 << 4 | 2 = 0x92
	//   octet3: 3 << 4 | 8 = 0x38
	//
	// So PLMN bytes are 02 92 38.
	//
	// MSIN "000000001" — 9 digits, odd-length → 4 paired bytes
	// + 1 odd-pad byte. Per TS 24.008 §10.5.1.3 BCD ordering: low
	// nibble is the EARLIER digit, high nibble is the LATER digit
	// (or 0xF pad on the final odd byte).
	//   bytes: 00 00 00 00 F1   ← pad 0xF in HIGH nibble of last byte.
	suci := []byte{
		0x01,             // type=SUCI / format=IMSI
		0x02, 0x92, 0x38, // PLMN MCC=202 MNC=839
		0x00, 0xf0, // Routing Indicator "0"
		0x00,                         // Null protection scheme
		0x00,                         // Home Network Public Key ID
		0x00, 0x00, 0x00, 0x00, 0xf1, // MSIN "000000001"
	}
	suciHex := bytesToHex(suci)

	const ranUeID = int64(0x5001)
	initial := buildInitialUEMessagePDU(t, ranUeID, suciHex)
	if err := gnb.Send(initial, 1); err != nil {
		t.Fatalf("initial-ue send: %v", err)
	}
	// Expect: DownlinkNASTransport carrying Auth Request.
	resp1, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv #1 (Auth Request): %v", err)
	}
	amfID, _, authReqNAS := decodeDownlinkNASTransport(t, resp1)
	if amfID == 0 {
		t.Fatal("AMF_UE_NGAP_ID is zero")
	}
	// Auth Request header: 0x7e 0x00 0x56 (msg type 86).
	if len(authReqNAS) < 3 || authReqNAS[0] != 0x7e || authReqNAS[2] != 0x56 {
		t.Fatalf("expected AuthRequest header, got % x", authReqNAS[:min(len(authReqNAS), 6)])
	}
	// Extract RAND (IEI 0x21, fixed 16 bytes) and AUTN (IEI 0x20, LV).
	rand, autn := extractRANDAUTN(t, authReqNAS[3:])

	// Compute UE-side RES* using Milenage + ConvA4.
	mil := mmt_crypto.NewMilenage(nil) // OPc supplied directly
	mil.SetOPc(opc)
	res, ck, ik, _, err := mil.F2345(k, rand)
	if err != nil {
		t.Fatalf("Milenage F2345: %v", err)
	}
	_ = autn // UE would validate via MAC-A here; stub trusts RAND/AUTN.
	resStar, err := mmt_crypto.ConvA4(ck, ik, "5G:mnc839.mcc202.3gppnetwork.org", rand, res)
	if err != nil {
		t.Fatalf("ConvA4 RES*: %v", err)
	}
	if len(resStar) != 16 {
		t.Fatalf("RES* len=%d, want 16", len(resStar))
	}

	// Send NAS Authentication Response wrapped in UplinkNASTransport.
	uplinkPDU := buildUplinkNASTransportAuthResponse(t, amfID, ranUeID, resStar)
	if err := gnb.Send(uplinkPDU, 1); err != nil {
		t.Fatalf("uplink-NAS send: %v", err)
	}

	// Expect: DownlinkNASTransport carrying Security Mode Command
	// (slice 2c — replaces slice 2b's placeholder Reject).
	resp2, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv #2 (SMC): %v", err)
	}
	_, _, smcWire := decodeDownlinkNASTransport(t, resp2)
	if len(smcWire) < 8 || smcWire[0] != 0x7e || smcWire[1] != 0x03 /* SHT=IntegrityNewContext */ {
		t.Fatalf("expected SMC (header 7e 03 ...), got % x", smcWire[:minInt(len(smcWire), 8)])
	}

	// UE side: derive NAS keys + unwrap SMC + verify MAC + send
	// SMComplete + receive Registration Accept + send Registration
	// Complete. Then assert UDSF UE-ctx state = REGISTERED.
	supiUE := supi
	const intAlg = 2 // NIA2
	const encAlg = 2 // NEA2
	knasInt, knasEnc, err := gmm.DeriveNASKeys(deriveKAMFForUE(t, ck, ik, autn, "5G:mnc839.mcc202.3gppnetwork.org", supiUE), intAlg, encAlg)
	if err != nil {
		t.Fatalf("UE DeriveNASKeys: %v", err)
	}

	// UE-side SecurityContext mirrors the AMF's. Counts start at
	// DL=0 (AMF just sent SMC at count 0); ULCount will be 0 when
	// we send SMComplete.
	ueSec := &gmm.SecurityContext{
		KNASint: knasInt, KNASenc: knasEnc,
		IntAlgID: intAlg, EncAlgID: encAlg,
		ULCount: 0, DLCount: 0,
	}
	smcPlain, err := unwrapForUE(ueSec, smcWire)
	if err != nil {
		t.Fatalf("UE: unwrap SMC: %v", err)
	}
	if len(smcPlain) < 3 || smcPlain[0] != 0x7e || smcPlain[2] != 0x5d /* msg 93 */ {
		t.Fatalf("UE: SMC inner not as expected: % x", smcPlain[:minInt(len(smcPlain), 6)])
	}
	// AMF advanced DLCount to 1 after SMC; mirror.
	ueSec.DLCount = 1

	// Build + send SMComplete (SHT=4, integrity+ciphered, ULCount=0).
	smcompletePlain := []byte{0x7e, 0x00, 0x5e} // EPD, SHT-plain, MT=94
	smcompleteWire, err := wrapForUE(ueSec, gmm.SHTIntegrityCipheredNewContext, smcompletePlain)
	if err != nil {
		t.Fatalf("UE: wrap SMComplete: %v", err)
	}
	ueSec.ULCount = 1 // wrapForUE advances it for us via the helper

	uplinkSMComplete := wrapUplinkNAS(t, amfID, ranUeID, smcompleteWire)
	if err := gnb.Send(uplinkSMComplete, 1); err != nil {
		t.Fatalf("UE: send SMComplete: %v", err)
	}

	// Expect: Initial Context Setup carrying Registration Accept plus
	// K_gNB and the mandatory TS 38.413 UE context IEs.
	resp3, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv #3 (RegAccept): %v", err)
	}
	_, _, regAcceptWire := decodeInitialContextSetupRequest(t, resp3)
	if len(regAcceptWire) < 8 || regAcceptWire[1] != 0x02 /* SHT=IntegrityCiphered */ {
		t.Fatalf("expected RegAccept (header 7e 02 ...), got % x", regAcceptWire[:minInt(len(regAcceptWire), 8)])
	}
	regAcceptPlain, err := unwrapForUE(ueSec, regAcceptWire)
	if err != nil {
		t.Fatalf("UE: unwrap RegAccept: %v", err)
	}
	if len(regAcceptPlain) < 3 || regAcceptPlain[2] != 0x42 /* msg 66 */ {
		t.Fatalf("UE: RegAccept inner not as expected: % x", regAcceptPlain[:minInt(len(regAcceptPlain), 6)])
	}
	ueSec.DLCount = 2

	// Build + send Registration Complete (SHT=2, ULCount=1).
	regCompletePlain := []byte{0x7e, 0x00, 0x43} // EPD, SHT-plain, MT=67
	regCompleteWire, err := wrapForUE(ueSec, gmm.SHTIntegrityCiphered, regCompletePlain)
	if err != nil {
		t.Fatalf("UE: wrap RegComplete: %v", err)
	}
	ueSec.ULCount = 2

	uplinkRegComplete := wrapUplinkNAS(t, amfID, ranUeID, regCompleteWire)
	if err := gnb.Send(uplinkRegComplete, 1); err != nil {
		t.Fatalf("UE: send RegComplete: %v", err)
	}

	// Give the AMF a moment to persist REGISTERED state.
	time.Sleep(200 * time.Millisecond)

	// Verify UDSF UE record reached REGISTERED.
	sc, err := state.New(state.Config{
		Endpoint:        udsfURL,
		APIVersion:      "v1",
		RequestTimeout:  3 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := sc.Start(ctx); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	defer sc.Stop(ctx)

	recID := fmt.Sprintf("ue-%020d", amfID)
	rec, err := sc.GetRecord(ctx, "amf", "ue-ctx", recID)
	if err != nil {
		t.Fatalf("UDSF UE-ctx record: %v", err)
	}
	var ue struct {
		State    int    `json:"state"`
		SUPI     string `json:"supi"`
		KAMF     []byte `json:"kamf"`
		KNASint  []byte `json:"knasInt"`
		KNASenc  []byte `json:"knasEnc"`
		ULCount  uint32 `json:"ulCount"`
		DLCount  uint32 `json:"dlCount"`
		GUTITMSI []byte `json:"gutiTmsi"`
	}
	if err := json.Unmarshal(rec.Body, &ue); err != nil {
		t.Fatalf("decode UE ctx: %v", err)
	}
	if ue.State != 7 { // UEStateRegistered (slice-2c constants 0..7)
		t.Fatalf("final state=%d, want 7 (REGISTERED)", ue.State)
	}
	if ue.SUPI != supi {
		t.Fatalf("persisted SUPI=%q, want %q", ue.SUPI, supi)
	}
	if len(ue.KAMF) != 32 || len(ue.KNASint) != 16 || len(ue.KNASenc) != 16 {
		t.Fatalf("security ctx lens: KAMF=%d KNASint=%d KNASenc=%d", len(ue.KAMF), len(ue.KNASint), len(ue.KNASenc))
	}
	if len(ue.GUTITMSI) != 4 {
		t.Fatalf("GUTI-TMSI len=%d, want 4", len(ue.GUTITMSI))
	}

	// --- north-star ---
	// Kill AMF-1, start AMF-2 sharing UDSF + etcd. Then send a
	// Service Request from the same UE — the new pod must serve it
	// from the UDSF-resident security context with no re-auth.
	stopAMF()

	amf2, stop2 := startAMFWithAUSF(t, udsfURL, etcdEP, "http://"+ausfApp.SBIAddr(), "amf-5gaka-peer")
	defer stop2()

	gnb2, err := amfngap.DialTCP(amf2.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP amf-2: %v", err)
	}
	defer gnb2.Close()
	ngSetup2 := buildNGSetupRequestPDU(t, "abcdef02", "stub-gnb-5gaka", "02f839", []byte{0x00, 0x00, 0x01})
	if err := gnb2.Send(ngSetup2, 0); err != nil {
		t.Fatalf("amf-2 NG Setup send: %v", err)
	}
	if _, _, err := gnb2.Recv(); err != nil {
		t.Fatalf("amf-2 NG Setup recv: %v", err)
	}

	// UE sends Service Request via UplinkNASTransport carrying the
	// SAME AMF_UE_NGAP_ID (the gNB always echoes the original AMF-
	// assigned ID; that's what makes the UE locatable in UDSF
	// across pod death).
	srPlain := []byte{0x7e, 0x00, 0x4c} // EPD, SHT-plain, MT=76 (ServiceRequest)
	srWire, err := wrapForUE(ueSec, gmm.SHTIntegrityCiphered, srPlain)
	if err != nil {
		t.Fatalf("UE: wrap ServiceRequest: %v", err)
	}
	ueSec.ULCount = 3

	uplinkSR := wrapUplinkNAS(t, amfID, ranUeID, srWire)
	if err := gnb2.Send(uplinkSR, 1); err != nil {
		t.Fatalf("UE: send ServiceRequest: %v", err)
	}

	// Expect: DownlinkNASTransport carrying Service Accept
	// (SHT=2, DLCount=2). NO re-auth — KAMF persisted via UDSF.
	resp4, _, err := gnb2.Recv()
	if err != nil {
		t.Fatalf("recv #4 (ServiceAccept): %v", err)
	}
	_, _, saWire := decodeDownlinkNASTransport(t, resp4)
	if len(saWire) < 8 || saWire[1] != 0x02 {
		t.Fatalf("expected SecuredDownlink (header 7e 02 ...), got % x", saWire[:minInt(len(saWire), 8)])
	}
	saPlain, err := unwrapForUE(ueSec, saWire)
	if err != nil {
		t.Fatalf("UE: unwrap ServiceAccept: %v", err)
	}
	if len(saPlain) < 3 || saPlain[2] != 0x4e /* msg 78 */ {
		t.Fatalf("UE: ServiceAccept inner not as expected: % x", saPlain[:minInt(len(saPlain), 6)])
	}
	// SUCCESS: UE attached to amf-2 with no re-authentication.
}

// unwrapForUE is the UE-side counterpart of WrapDownlinkSecure: it
// validates an AMF-sent downlink security envelope and returns the
// plain NAS inside. Hard-codes direction = downlink (1) and uses
// sec.DLCount as the expected wire COUNT.
//
// Inlined here (rather than re-using gmm.UnwrapUplinkSecure) because
// the production helper is direction = uplink only — it serves the
// AMF, which only receives uplinks.
func unwrapForUE(sec *gmm.SecurityContext, pdu []byte) ([]byte, error) {
	if len(pdu) < 7 {
		return nil, fmt.Errorf("unwrapForUE: pdu too short %d", len(pdu))
	}
	sht := pdu[1]
	cipher := sht == gmm.SHTIntegrityCiphered || sht == gmm.SHTIntegrityCipheredNewContext
	macWire := pdu[2:6]
	sqn := pdu[6]
	inner := pdu[7:]
	count := (sec.DLCount &^ 0xFF) | uint32(sqn)

	macInput := append([]byte{sqn}, inner...)
	macWant, err := mmt_crypto.NIA2(sec.KNASint, count, 1 /*bearer*/, 1 /*downlink*/, macInput)
	if err != nil {
		return nil, err
	}
	if !bytesEqualCT(macWire, macWant) {
		return nil, fmt.Errorf("unwrapForUE: MAC mismatch count=%d", count)
	}
	plain := inner
	if cipher {
		dec, err := mmt_crypto.NEA2(sec.KNASenc, count, 1, 1, inner)
		if err != nil {
			return nil, err
		}
		plain = dec
	}
	return plain, nil
}

func bytesEqualCT(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}

// wrapForUE is the UE-side counterpart of WrapDownlinkSecure — it
// wraps a plain NAS payload as "uplink-from-UE" by using direction =
// uplink (0) and the supplied count in the ULCount slot.
//
// We implement it inline to avoid a circular dependency between the
// test package and gmm's internal helpers. NIA2/NEA2 themselves take
// (count, bearer, dir, ...) directly.
func wrapForUE(sec *gmm.SecurityContext, sht uint8, plain []byte) ([]byte, error) {
	// Borrow the gmm package's keys + counts; just toggle direction
	// by re-implementing the wrap. Inline because the prod helper
	// hard-codes downlink direction.
	count := sec.ULCount
	inner := plain
	if sht == gmm.SHTIntegrityCiphered || sht == gmm.SHTIntegrityCipheredNewContext {
		enc, err := mmt_crypto.NEA2(sec.KNASenc, count, 1 /*bearer*/, 0 /*uplink*/, plain)
		if err != nil {
			return nil, err
		}
		inner = enc
	}
	sqn := byte(count & 0xff)
	macInput := append([]byte{sqn}, inner...)
	mac, err := mmt_crypto.NIA2(sec.KNASint, count, 1, 0, macInput)
	if err != nil {
		return nil, err
	}
	out := []byte{0x7e, sht}
	out = append(out, mac...)
	out = append(out, sqn)
	out = append(out, inner...)
	return out, nil
}

// deriveKAMFForUE computes K_AUSF then K_SEAF then K_AMF on the UE
// side. Mirrors what AUSF + AMF compute on the network side, using
// AUTN to extract SQN^AK for K_AUSF (TS 33.501 §A.2).
func deriveKAMFForUE(t *testing.T, ck, ik, autn []byte, snName, supi string) []byte {
	t.Helper()
	// SQN^AK = first 6 octets of AUTN.
	if len(autn) < 6 {
		t.Fatalf("AUTN too short: %d", len(autn))
	}
	sqnXorAK := autn[:6]
	kausf, err := mmt_crypto.ConvA2(ck, ik, snName, sqnXorAK)
	if err != nil {
		t.Fatalf("ConvA2: %v", err)
	}
	kseaf, err := mmt_crypto.ConvA6(kausf, snName)
	if err != nil {
		t.Fatalf("ConvA6: %v", err)
	}
	identity, err := imsiIdentityForUE(supi)
	if err != nil {
		t.Fatalf("UE IMSI identity: %v", err)
	}
	kamf, err := mmt_crypto.ConvA7(kseaf, identity, []byte{0x00, 0x00})
	if err != nil {
		t.Fatalf("ConvA7: %v", err)
	}
	return kamf
}

// TS 33.501 v19.6.0 §A.7.0 P0 is the IMSI identity (TS 23.003 §2.2),
// not the SBI SUPI type prefix. Keep this UE-side validation independent
// of the AMF's production supiIdentity helper; never bypass MAC verification.
func imsiIdentityForUE(supi string) ([]byte, error) {
	identity := strings.TrimPrefix(supi, "imsi-")
	if len(identity) == 0 || len(identity) > 15 {
		return nil, fmt.Errorf("IMSI must contain 1..15 decimal digits")
	}
	for _, digit := range identity {
		if digit < '0' || digit > '9' {
			return nil, fmt.Errorf("invalid IMSI identity")
		}
	}
	return []byte(identity), nil
}

func TestUEKAMFUsesIMSIIdentityNotSBIPrefix(t *testing.T) {
	const digits = "001010000000001"
	identity, err := imsiIdentityForUE("imsi-" + digits)
	if err != nil || string(identity) != digits {
		t.Fatalf("identity=%q err=%v", identity, err)
	}
	for _, bad := range []string{"", "imsi-", "nai-user@example.test", "imsi-1234x", "1234567890123456"} {
		if _, err := imsiIdentityForUE(bad); err == nil {
			t.Fatalf("invalid identity accepted: %q", bad)
		}
	}
	kseaf := bytes.Repeat([]byte{0x31}, 32)
	got, err := mmt_crypto.ConvA7(kseaf, identity, []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	want, err := mmt_crypto.ConvA7(kseaf, []byte(digits), []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := mmt_crypto.ConvA7(kseaf, []byte("imsi-"+digits), []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) || bytes.Equal(got, wrong) {
		t.Fatal("KAMF derivation did not distinguish IMSI P0 from SBI SUPI")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// buildUplinkNASTransportAuthResponse wraps a NAS Authentication
// Response (carrying RES*) in an NGAP UplinkNASTransport PDU.
func buildUplinkNASTransportAuthResponse(t *testing.T, amfUeNgapID, ranUeNgapID int64, resStar []byte) []byte {
	t.Helper()
	if len(resStar) != 16 {
		t.Fatalf("RES* len=%d, want 16", len(resStar))
	}
	// NAS Authentication Response:
	//   0x7e 0x00 0x57 — header (msg type 87)
	//   IE 0x2d (AuthenticationResponseParameter) + LV
	nas := []byte{0x7e, 0x00, 0x57, 0x2d, byte(len(resStar))}
	nas = append(nas, resStar...)
	// User Location Information (mandatory) — reuse the same minimal
	// NR cell as InitialUEMessage.
	return wrapUplinkNAS(t, amfUeNgapID, ranUeNgapID, nas)
}

// --- NAS / NGAP build helpers ---

// extractRANDAUTN scans the IE list past the AuthRequest fixed
// header (NgKSI/Spare byte + LV-ABBA) for the optional RAND (IEI
// 0x21, fixed 16 bytes) and AUTN (IEI 0x20, LV).
func extractRANDAUTN(t *testing.T, ies []byte) (rand, autn []byte) {
	t.Helper()
	// Skip the fixed prefix: 1-byte NgKSI/Spare + LV ABBA (length byte + value).
	if len(ies) < 2 {
		t.Fatalf("AuthRequest IE list too short")
	}
	off := 1
	abbaLen := int(ies[off])
	off += 1 + abbaLen
	for off < len(ies) {
		iei := ies[off]
		off++
		switch iei {
		case 0x21:
			if off+16 > len(ies) {
				t.Fatal("truncated RAND IE")
			}
			rand = append([]byte(nil), ies[off:off+16]...)
			off += 16
		case 0x20:
			if off >= len(ies) {
				t.Fatal("truncated AUTN length")
			}
			ln := int(ies[off])
			off++
			if off+ln > len(ies) {
				t.Fatal("truncated AUTN value")
			}
			autn = append([]byte(nil), ies[off:off+ln]...)
			off += ln
		default:
			// Unknown — bail; AMF in slice 2b only emits RAND+AUTN.
			return rand, autn
		}
	}
	return rand, autn
}

func bytesToHex(b []byte) string {
	const hexChars = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hexChars[v>>4]
		out[i*2+1] = hexChars[v&0x0f]
	}
	return string(out)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
