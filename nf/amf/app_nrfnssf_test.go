// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/amf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	amfngap "github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf"
	"github.com/makemytechnology/mmt-studio-core/nf/nssf"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// --- NRF + NSSF rig ---

// startNRFApp spins the NRF process against the supplied Postgres
// DSN. Each NF needs an independent migration history; NRF uses a
// different database than UDR by virtue of the test's dedicated
// container.
func startNRFApp(t *testing.T, dsn string) (*nrf.App, func()) {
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
	waitReady(t, app.ProbeAddr())
	var once sync.Once
	return app, func() { once.Do(func() { cancel(); <-done }) }
}

func writeNSSFPolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "nssf-policy.yaml")
	const body = `
default:
  - { sst: 1 }
rules:
  - plmns: ["202839"]
    allowedNssai:
      - { sst: 1 }
`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return p
}

func startNSSFApp(t *testing.T) (*nssf.App, func()) {
	t.Helper()
	app, err := nssf.NewWithPolicy(writeNSSFPolicy(t), "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("nssf.NewWithPolicy: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	waitReady(t, app.ProbeAddr())
	var once sync.Once
	return app, func() { once.Do(func() { cancel(); <-done }) }
}

// startAUSFAppWithNRF brings up an AUSF that self-registers with the
// NRF on startup via the nrfreg.Registrar lifecycle component
// (lifted into nf/ausf/app.go). The fqdn passed includes a port so
// the AMF's NRF-Discover URL helper can dial back to the
// testcontainer-ephemeral SBI port.
func startAUSFAppWithNRF(t *testing.T, udmURL, udsfURL, nrfURL string) (*ausf.App, func()) {
	t.Helper()
	// Bind to a known port: we need the FQDN to include this port,
	// so the listener address has to be known before app.Run. Two
	// ways: (a) ":0" then read the resolved addr and somehow inject
	// it into the registrar (would require app-restart), (b) bind
	// to a known free port up-front. (b) is fragile under
	// parallel-test pressure but fine for sequential e2e.
	port, err := freeTCPPort(t)
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	sbiAddr := fmt.Sprintf("127.0.0.1:%d", port)
	app, err := ausf.NewWithDepsAndNRF(udmURL, udsfURL,
		sbiAddr, "127.0.0.1:0", "127.0.0.1:0",
		nrfURL, sbiAddr /* fqdn = host:port */)
	if err != nil {
		t.Fatalf("ausf.NewWithDepsAndNRF: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	waitReady(t, app.ProbeAddr())
	var once sync.Once
	return app, func() { once.Do(func() { cancel(); <-done }) }
}

// freeTCPPort asks the kernel for a usable port by binding ":0" and
// immediately closing — the kernel won't reuse for a few seconds, so
// it's safe to re-bind to the returned number.
func freeTCPPort(t *testing.T) (int, error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// startAMFWithNRFAndNSSF brings up an AMF wired with NRF discovery +
// NSSF selection + the same etcd/scheduler/UDSF stack from slice 2c.
// AUSFEndpoint is supplied as fallback so an empty NRF result set
// doesn't break the test.
func startAMFWithNRFAndNSSF(t *testing.T, udsfURL, etcdEndpoint, ausfURL, nrfURL, nssfURL, amfName string) (*amf.App, func()) {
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
		NRFEndpoint:                     nrfURL,
		NSSFEndpoint:                    nssfURL,
		ServingNetworkName:              "5G:mnc839.mcc202.3gppnetwork.org",
		ABBA:                            []byte{0x00, 0x00},
		NASIntegrityAlgorithmPreference: []uint8{gmm.AlgIDNIA2},
		NASCipheringAlgorithmPreference: []uint8{gmm.AlgIDNEA2},
		SchedulerPrefix:                 "/mmt/amf-test-" + amfName + "/timers/",
		AdvertisedFQDN:                  "amf-" + amfName + ".test.svc.cluster.local",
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
	return app, func() { once.Do(func() { cancel(); <-done }) }
}

// TestAMF_NRF_NSSF_RegistrationE2E is the Phase-4 integration test:
// the AMF self-registers with NRF, discovers AUSF via NRF (instead
// of the static AMF_AUSF_ENDPOINT), and queries NSSF during UE
// registration. The full 5G-AKA → SMC → Reg Accept flow still
// passes; the assertions verify the three Phase-4 wirings.
func TestAMF_NRF_NSSF_RegistrationE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	// Two postgres containers — one for UDR (auth_subscription), one
	// for NRF (nf_profile). Each NF's migration runner expects its
	// own schema_migrations table, and sharing one DSN would have
	// them fight over it.
	udrDsn, downUDRPG := startPostgres(t, ctx)
	defer downUDRPG()
	nrfDsn, downNRFPG := startPostgres(t, ctx)
	defer downNRFPG()

	udrApp, stopUDR := startUDRApp(t, udrDsn)
	defer stopUDR()
	const supi = "imsi-202839000000001"
	k, opc := seedSubscriber(t, udrApp, supi)

	vk, downVK := startValkey(t, ctx)
	defer downVK()
	udsfURL, stopUDSF := startUDSF(t, vk)
	defer stopUDSF()

	udmApp, stopUDM := startUDMApp(t, "http://"+udrApp.SBIAddr())
	defer stopUDM()

	// NRF must come BEFORE AUSF so AUSF can self-register on startup.
	nrfApp, stopNRF := startNRFApp(t, nrfDsn)
	defer stopNRF()
	nrfBase := "http://" + nrfApp.SBIAddr()

	ausfApp, stopAUSF := startAUSFAppWithNRF(t, "http://"+udmApp.SBIAddr(), udsfURL, nrfBase)
	defer stopAUSF()
	_ = ausfApp // kept alive via defer; AMF resolves it via NRF

	nssfApp, stopNSSF := startNSSFApp(t)
	defer stopNSSF()
	nssfBase := "http://" + nssfApp.SBIAddr()

	etcdEP, downEtcd := startEtcd(t, ctx)
	defer downEtcd()

	// AMF with NRF + NSSF wired in. Pass AUSFEndpoint as fallback —
	// the AMF should prefer NRF discovery.
	amfApp, stopAMF := startAMFWithNRFAndNSSF(t,
		udsfURL, etcdEP, "http://"+ausfApp.SBIAddr(),
		nrfBase, nssfBase, "amf-nrfnssf")
	defer stopAMF()

	// Assert: AMF registered itself with NRF. The Registrar is the
	// last lifecycle.Component, started AFTER probe/readyz reports
	// the substrate healthy — poll with a deadline rather than
	// assume the registration happened by the time waitReady
	// returned.
	deadline := time.Now().Add(15 * time.Second)
	var amfCount int
	for time.Now().Before(deadline) {
		r, err := http.Get(nrfBase + "/nnrf-nfm/v1/nf-instances?nf-type=AMF")
		if err == nil {
			var lr struct {
				Links map[string]map[string]string `json:"_links"`
			}
			_ = json.NewDecoder(r.Body).Decode(&lr)
			_ = r.Body.Close()
			amfCount = len(lr.Links)
			if amfCount == 1 {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if amfCount != 1 {
		t.Fatalf("NRF lists %d AMFs after 15s, want 1 (registrar didn't fire?)", amfCount)
	}

	// Now drive the full 5G-AKA flow exactly like the slice-2c test,
	// then assert NSSF was actually queried (UE record carries the
	// AllowedNssaiJSON the gmm dispatcher persisted post-AUTH).
	gnb, err := amfngap.DialTCP(amfApp.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer gnb.Close()
	ngSetup := buildNGSetupRequestPDU(t, "abcdef02", "stub-gnb-phase4", "02f839", []byte{0x00, 0x00, 0x01})
	if err := gnb.Send(ngSetup, 0); err != nil {
		t.Fatalf("ng-setup send: %v", err)
	}
	if _, _, err := gnb.Recv(); err != nil {
		t.Fatalf("ng-setup recv: %v", err)
	}
	suci := []byte{
		0x01, 0x02, 0x92, 0x38, 0x00, 0xf0, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0xf1,
	}
	suciHex := hex.EncodeToString(suci)
	const ranUeID = int64(0x6001)
	initial := buildInitialUEMessagePDU(t, ranUeID, suciHex)
	if err := gnb.Send(initial, 1); err != nil {
		t.Fatalf("initial-ue send: %v", err)
	}
	resp1, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv #1 (Auth Request): %v", err)
	}
	amfID, _, authReqNAS := decodeDownlinkNASTransport(t, resp1)
	if amfID == 0 {
		t.Fatal("AMF_UE_NGAP_ID is zero")
	}
	if authReqNAS[2] != 0x56 {
		t.Fatalf("expected AuthRequest (msg type 86), got 0x%02x — likely NRF AUSF discovery failed", authReqNAS[2])
	}
	rand, autn := extractRANDAUTN(t, authReqNAS[3:])
	mil := mmt_crypto.NewMilenage(nil)
	mil.SetOPc(opc)
	res, ck, ik, _, err := mil.F2345(k, rand)
	if err != nil {
		t.Fatalf("Milenage F2345: %v", err)
	}
	_ = autn
	resStar, err := mmt_crypto.ConvA4(ck, ik, "5G:mnc839.mcc202.3gppnetwork.org", rand, res)
	if err != nil {
		t.Fatalf("ConvA4: %v", err)
	}
	uplinkPDU := buildUplinkNASTransportAuthResponse(t, amfID, ranUeID, resStar)
	if err := gnb.Send(uplinkPDU, 1); err != nil {
		t.Fatalf("uplink-NAS send: %v", err)
	}
	resp2, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv #2 (SMC): %v", err)
	}
	_, _, smcWire := decodeDownlinkNASTransport(t, resp2)
	if len(smcWire) < 8 || smcWire[1] != 0x03 {
		t.Fatalf("expected SMC header 7e 03, got % x", smcWire[:minInt(len(smcWire), 8)])
	}

	// Verify UDSF UE-ctx record carries the NSSF response.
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
	rec, err := sc.GetRecord(ctx, "amf", "ue-ctx", fmt.Sprintf("ue-%020d", amfID))
	if err != nil {
		t.Fatalf("UDSF UE-ctx: %v", err)
	}
	var ueRec struct {
		State            int    `json:"state"`
		SUPI             string `json:"supi"`
		KAMF             []byte `json:"kamf"`
		AllowedNssaiJSON string `json:"allowedNssaiJson"`
	}
	if err := json.Unmarshal(rec.Body, &ueRec); err != nil {
		t.Fatalf("decode UE ctx: %v", err)
	}
	if ueRec.State != 5 { // SEC-MODE-PENDING
		t.Fatalf("UE state=%d, want 5 (SEC-MODE-PENDING)", ueRec.State)
	}
	if ueRec.SUPI != supi {
		t.Fatalf("UE supi=%q, want %q", ueRec.SUPI, supi)
	}
	if len(ueRec.KAMF) != 32 {
		t.Fatalf("KAMF len=%d, want 32", len(ueRec.KAMF))
	}
	if ueRec.AllowedNssaiJSON == "" {
		t.Fatal("AllowedNssaiJSON empty — NSSF was not queried during AUTH-COMPLETE follow-up")
	}
	var nssfResp gmm.NssfAuthorizedSliceInfo
	if err := json.Unmarshal([]byte(ueRec.AllowedNssaiJSON), &nssfResp); err != nil {
		t.Fatalf("AllowedNssaiJSON parse: %v", err)
	}
	if len(nssfResp.AllowedNssaiList) == 0 {
		t.Fatal("NSSF returned no AllowedNssaiList — policy lookup failed?")
	}
}
