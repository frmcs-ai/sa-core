// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/nf/amf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	amfngap "github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// reserveLocalPort grabs an ephemeral port and releases it so the AMF
// can bind it — needed because AdvertisedSBIBase (the deregCallbackUri
// host the UDM calls back on) must be known at construction time.
func reserveLocalPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// startAMFWithUDM brings up an AMF with the Nudm_UECM leg enabled:
// UDMEndpoint set and the SBI listener bound to a pre-reserved port so
// AdvertisedSBIBase (= the callback base handed to the UDM) matches.
func startAMFWithUDM(t *testing.T, udsfURL, etcdEndpoint, ausfURL, udmURL, amfName string) (*amf.App, func()) {
	t.Helper()
	sbiAddr := reserveLocalPort(t)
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
		SBIAddr:                         sbiAddr,
		AdvertisedSBIBase:               "http://" + sbiAddr,
		Identity:                        defaultIdentity(amfName),
		AUSFEndpoint:                    ausfURL,
		UDMEndpoint:                     udmURL,
		ServingNetworkName:              "5G:mnc839.mcc202.3gppnetwork.org",
		ABBA:                            []byte{0x00, 0x00},
		NASIntegrityAlgorithmPreference: []uint8{gmm.AlgIDNIA2},
		NASCipheringAlgorithmPreference: []uint8{gmm.AlgIDNEA2},
		SchedulerPrefix:                 "/mmt/amf-test-" + amfName + "/timers/",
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

// registerUEToRegistered drives a full registration (5G-AKA + SMC +
// Registration Accept + Registration Complete) on the given gNB
// connection and returns the resolved AMF_UE_NGAP_ID plus the UE-side
// security context.
func registerUEToRegistered(t *testing.T, gnb amfngap.IncomingConn, ranUeID int64, k, opc []byte, supi string) (int64, *gmm.SecurityContext) {
	t.Helper()
	reply, amfID, ueSec := driveTo5GAKASMComplete(t, gnb, ranUeID, k, opc, supi)
	if len(reply) < 3 || reply[1] != 0x02 {
		t.Fatalf("expected secured Registration Accept, got % x", reply[:minInt(len(reply), 8)])
	}
	if _, err := unwrapForUE(ueSec, reply); err != nil {
		t.Fatalf("UE unwrap RegAccept: %v", err)
	}
	ueSec.DLCount = 2
	regCompleteWire, err := wrapForUE(ueSec, gmm.SHTIntegrityCiphered, []byte{0x7e, 0x00, 0x43})
	if err != nil {
		t.Fatalf("UE wrap RegComplete: %v", err)
	}
	ueSec.ULCount = 2
	if err := gnb.Send(wrapUplinkNAS(t, amfID, ranUeID, regCompleteWire), 1); err != nil {
		t.Fatalf("RegComplete send: %v", err)
	}
	time.Sleep(500 * time.Millisecond) // REGISTERED persist + UECM PUT
	return amfID, ueSec
}

// getUECMRegistration reads the UDM's stored AMF registration.
func getUECMRegistration(t *testing.T, udmSBI, supi string) (status int, amfInstanceID, deregCallbackURI string) {
	t.Helper()
	resp, err := http.Get("http://" + udmSBI + "/nudm-uecm/v1/" + supi + "/registrations/amf-3gpp-access")
	if err != nil {
		t.Fatalf("UDM UECM GET: %v", err)
	}
	defer resp.Body.Close()
	var reg struct {
		AmfInstanceId    string `json:"amfInstanceId"`
		DeregCallbackUri string `json:"deregCallbackUri"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reg)
	return resp.StatusCode, reg.AmfInstanceId, reg.DeregCallbackUri
}

// TestAMF_UECM_RegistrationLoop_E2E is the Nudm_UECM north-star, one
// stack, three acts:
//
//  1. UE registers via AMF-A → the AMF PUTs its serving-AMF
//     registration at the UDM (TS 29.503 §5.3.2.2.2) with a
//     context-scoped deregCallbackUri.
//  2. The same UE registers via AMF-B → the UDM replaces the
//     registration and pushes DeregistrationNotification
//     (UE_INITIAL_REGISTRATION, §5.3.2.3.2) to AMF-A's callback;
//     AMF-A releases its stale context locally (no NAS) while AMF-B's
//     fresh context survives.
//  3. Operator triggers the UDM-initiated NW deregistration
//     (POST /debug/udm/deregister, SUBSCRIPTION_WITHDRAWN) → the UDM
//     notifies AMF-B, which runs the network-initiated
//     de-registration (TS 24.501 §5.5.2.3): MT DEREGISTRATION REQUEST
//     on the gNB, DEREGISTRATION ACCEPT back, context cleanup —
//     scenario 8 driven by the UDM instead of the AMF admin endpoint.
//
// Plus the best-effort leg: AMF-C points at a dead UDM and the UE
// still registers to completion.
func TestAMF_UECM_RegistrationLoop_E2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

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
	etcdEP, downEtcd := startEtcd(t, ctx)
	defer downEtcd()

	udmURL := "http://" + udmApp.SBIAddr()
	ausfURL := "http://" + ausfApp.SBIAddr()

	amfA, stopA := startAMFWithUDM(t, udsfURL, etcdEP, ausfURL, udmURL, "amf-uecm-a")
	defer stopA()
	amfB, stopB := startAMFWithUDM(t, udsfURL, etcdEP, ausfURL, udmURL, "amf-uecm-b")
	defer stopB()

	stateCli, err := state.New(state.Config{
		Endpoint: udsfURL, APIVersion: "v1",
		RequestTimeout: 3 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := stateCli.Start(ctx); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	defer stateCli.Stop(ctx)

	// --- Act 1: register via AMF-A; the UDM holds A's registration. ---
	gnbA, err := amfngap.DialTCP(amfA.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP A: %v", err)
	}
	defer gnbA.Close()
	if err := gnbA.Send(buildNGSetupRequestPDU(t, "abcdef0a", "gnb-uecm-a", "02f839", []byte{0x00, 0x00, 0x01}), 0); err != nil {
		t.Fatalf("ng-setup A send: %v", err)
	}
	if _, _, err := gnbA.Recv(); err != nil {
		t.Fatalf("ng-setup A recv: %v", err)
	}
	amfIDA, _ := registerUEToRegistered(t, gnbA, 0xA001, k, opc, supi)

	status, gotInstance, gotCb := getUECMRegistration(t, udmApp.SBIAddr(), supi)
	if status != http.StatusOK {
		t.Fatalf("UDM UECM GET after A status=%d, want 200", status)
	}
	if gotInstance != amfA.NfInstanceId().String() {
		t.Fatalf("serving AMF=%s, want AMF-A %s", gotInstance, amfA.NfInstanceId())
	}
	wantCbFrag := "/callbacks/nudm-uecm/deregistrations/" + supi + "/"
	if !strings.Contains(gotCb, wantCbFrag) {
		t.Fatalf("deregCallbackUri=%q, want it to contain %q", gotCb, wantCbFrag)
	}

	// --- Act 2: takeover — same UE registers via AMF-B. The UDM
	// notifies AMF-A (UE_INITIAL_REGISTRATION); A tears down its stale
	// context locally, B's context stays. ---
	gnbB, err := amfngap.DialTCP(amfB.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP B: %v", err)
	}
	defer gnbB.Close()
	if err := gnbB.Send(buildNGSetupRequestPDU(t, "abcdef0b", "gnb-uecm-b", "02f839", []byte{0x00, 0x00, 0x01}), 0); err != nil {
		t.Fatalf("ng-setup B send: %v", err)
	}
	if _, _, err := gnbB.Recv(); err != nil {
		t.Fatalf("ng-setup B recv: %v", err)
	}
	amfIDB, ueSecB := registerUEToRegistered(t, gnbB, 0xB001, k, opc, supi)

	status, gotInstance, _ = getUECMRegistration(t, udmApp.SBIAddr(), supi)
	if status != http.StatusOK || gotInstance != amfB.NfInstanceId().String() {
		t.Fatalf("after takeover: status=%d instance=%s, want 200 + AMF-B %s",
			status, gotInstance, amfB.NfInstanceId())
	}
	if _, err := stateCli.GetRecord(ctx, "amf", "ue-ctx", fmt.Sprintf("ue-%020d", amfIDA)); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("old (AMF-A) UE ctx after takeover: err=%v, want ErrNotFound (locally de-registered)", err)
	}
	if _, err := stateCli.GetRecord(ctx, "amf", "ue-ctx", fmt.Sprintf("ue-%020d", amfIDB)); err != nil {
		t.Fatalf("new (AMF-B) UE ctx after takeover: %v, want it intact", err)
	}

	// --- Act 3: UDM-initiated NW deregistration (subscription
	// withdrawn) drives the network-initiated de-registration at
	// AMF-B. ---
	resp, err := http.Post("http://"+udmApp.ProbeAddr()+"/debug/udm/deregister",
		"application/json", bytes.NewReader([]byte(fmt.Sprintf(`{"supi":%q}`, supi))))
	if err != nil {
		t.Fatalf("UDM admin deregister: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("UDM admin deregister status=%d, want 202", resp.StatusCode)
	}

	// AMF-B must have sent the MT DEREGISTRATION REQUEST (0x47) with
	// re-registration NOT required (§9.11.3.20 bit 3 clear).
	raw, _, err := gnbB.Recv()
	if err != nil {
		t.Fatalf("recv MT DeregistrationRequest: %v", err)
	}
	_, _, mtWire := decodeDownlinkNASTransport(t, raw)
	mtPlain, err := unwrapForUE(ueSecB, mtWire)
	if err != nil {
		t.Fatalf("UE unwrap MT DeregistrationRequest: %v", err)
	}
	if len(mtPlain) < 4 || mtPlain[2] != 0x47 {
		t.Fatalf("expected MT DeregistrationRequest (0x47), got % x", mtPlain[:minInt(len(mtPlain), 6)])
	}
	if mtPlain[3]&0x04 != 0 {
		t.Fatalf("De-registration type=%#x: re-registration required set, want clear for SUBSCRIPTION_WITHDRAWN", mtPlain[3])
	}

	// UE answers DEREGISTRATION ACCEPT (0x48); the context goes away
	// cluster-wide and the UDM's registration is gone too.
	ueSecB.DLCount++
	accWire, err := wrapForUE(ueSecB, gmm.SHTIntegrityCiphered, []byte{0x7e, 0x00, 0x48})
	if err != nil {
		t.Fatalf("UE wrap DeregistrationAccept: %v", err)
	}
	if err := gnbB.Send(wrapUplinkNAS(t, amfIDB, 0xB001, accWire), 1); err != nil {
		t.Fatalf("DeregistrationAccept send: %v", err)
	}
	time.Sleep(500 * time.Millisecond)

	if _, err := stateCli.GetRecord(ctx, "amf", "ue-ctx", fmt.Sprintf("ue-%020d", amfIDB)); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("UE ctx after UDM-driven dereg: err=%v, want ErrNotFound", err)
	}
	if status, _, _ = getUECMRegistration(t, udmApp.SBIAddr(), supi); status != http.StatusNotFound {
		t.Fatalf("UDM registration after admin dereg status=%d, want 404", status)
	}

	// --- Best-effort: AMF-C points at a dead UDM; registration still
	// completes. ---
	deadUDM := "http://" + reserveLocalPort(t) // nothing listens here
	amfC, stopC := startAMFWithUDM(t, udsfURL, etcdEP, ausfURL, deadUDM, "amf-uecm-c")
	defer stopC()
	gnbC, err := amfngap.DialTCP(amfC.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP C: %v", err)
	}
	defer gnbC.Close()
	if err := gnbC.Send(buildNGSetupRequestPDU(t, "abcdef0c", "gnb-uecm-c", "02f839", []byte{0x00, 0x00, 0x01}), 0); err != nil {
		t.Fatalf("ng-setup C send: %v", err)
	}
	if _, _, err := gnbC.Recv(); err != nil {
		t.Fatalf("ng-setup C recv: %v", err)
	}
	amfIDC, _ := registerUEToRegistered(t, gnbC, 0xC001, k, opc, supi)

	rec, err := stateCli.GetRecord(ctx, "amf", "ue-ctx", fmt.Sprintf("ue-%020d", amfIDC))
	if err != nil {
		t.Fatalf("UE ctx after registration with dead UDM: %v", err)
	}
	var ueRec struct {
		State int `json:"state"`
	}
	if err := json.Unmarshal(rec.Body, &ueRec); err != nil {
		t.Fatalf("decode UE ctx: %v", err)
	}
	const ueStateRegistered = 7 // gmm.UEStateRegistered
	if ueRec.State != ueStateRegistered {
		t.Fatalf("UE state=%d, want REGISTERED(%d) — UDM outage must not block registration", ueRec.State, ueStateRegistered)
	}
}
