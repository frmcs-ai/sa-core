// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	amfngap "github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// TestAMF_Deregistration_E2E drives a full registration to REGISTERED
// and then a UE-originating DEREGISTRATION REQUEST (TS 24.501
// §5.5.2.2), asserting:
//
//   - the AMF answers a secured DEREGISTRATION ACCEPT (0x46),
//   - the NSACF received the registered-UE DECREASE (the counterpart
//     of the INCREASE at Registration Accept),
//   - the UE context record is GONE from UDSF — the context release
//     is cluster-visible, not pod-local.
func TestAMF_Deregistration_E2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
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

	nsacf := newFakeNSACF()
	defer nsacf.srv.Close()

	amfApp, stopAMF := startAMFWithNSACF(t, udsfURL, etcdEP,
		"http://"+ausfApp.SBIAddr(), nsacf.srv.URL, "amf-dereg")
	defer stopAMF()

	gnb, err := amfngap.DialTCP(amfApp.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer gnb.Close()
	ngSetup := buildNGSetupRequestPDU(t, "abcdef04", "stub-gnb-dereg", "02f839", []byte{0x00, 0x00, 0x01})
	if err := gnb.Send(ngSetup, 0); err != nil {
		t.Fatalf("ng-setup send: %v", err)
	}
	if _, _, err := gnb.Recv(); err != nil {
		t.Fatalf("ng-setup recv: %v", err)
	}

	// Register through to REGISTERED: SMComplete → RegAccept →
	// RegComplete.
	const ranUeID = int64(0x8001)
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
	time.Sleep(300 * time.Millisecond) // REGISTERED persist

	// DEREGISTRATION REQUEST (UE originating): De-registration type
	// octet = normal de-registration + 3GPP access (§9.11.3.20),
	// ngKSI 0.
	deregPlain := []byte{0x7e, 0x00, 0x45, 0x01}
	deregWire, err := wrapForUE(ueSec, gmm.SHTIntegrityCiphered, deregPlain)
	if err != nil {
		t.Fatalf("UE wrap DeregistrationRequest: %v", err)
	}
	if err := gnb.Send(wrapUplinkNAS(t, amfID, ranUeID, deregWire), 1); err != nil {
		t.Fatalf("DeregistrationRequest send: %v", err)
	}

	// Expect the secured DEREGISTRATION ACCEPT.
	respAcc, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv DeregistrationAccept: %v", err)
	}
	_, _, accWire := decodeDownlinkNASTransport(t, respAcc)
	if len(accWire) < 3 || accWire[1] != 0x02 {
		t.Fatalf("expected secured downlink (7e 02), got % x", accWire[:minInt(len(accWire), 8)])
	}
	accPlain, err := unwrapForUE(ueSec, accWire)
	if err != nil {
		t.Fatalf("UE unwrap DeregistrationAccept: %v", err)
	}
	if len(accPlain) < 3 || accPlain[2] != 0x46 {
		t.Fatalf("expected DeregistrationAccept (msg 0x46), got % x", accPlain[:minInt(len(accPlain), 6)])
	}

	// NSACF must have seen INCREASE (registration) then DECREASE.
	reqs := nsacf.recorded()
	if len(reqs) != 2 {
		t.Fatalf("NSACF saw %d requests, want 2 (INCREASE + DECREASE): %+v", len(reqs), reqs)
	}
	if reqs[1].Supi != supi || reqs[1].Flag != "DECREASE" {
		t.Fatalf("NSACF request #2 = %+v, want DECREASE for %s", reqs[1], supi)
	}

	// UE context record must be gone from UDSF.
	sc, err := state.New(state.Config{
		Endpoint: udsfURL, APIVersion: "v1",
		RequestTimeout: 3 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := sc.Start(ctx); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	defer sc.Stop(ctx)
	_, err = sc.GetRecord(ctx, "amf", "ue-ctx", fmt.Sprintf("ue-%020d", amfID))
	if !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("UE ctx after dereg: err=%v, want ErrNotFound (record must be deleted)", err)
	}
}
