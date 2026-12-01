// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

// handler_release_test.go — NGAP UE Context Release wiring
// (TS 38.413 §8.3.2 / §8.3.3): every IKE-SA-death path must emit
// exactly one UE Context Release Request toward the AMF with the
// right cause, an AMF Release Command must be confirmed with Release
// Complete plus local teardown, and none of it may ever block or
// break the local teardown (N2 down, no AMF binding, double release).

import (
	"net"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/eap5g"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
)

// bindAMF stamps the AMF-side N2 identity onto a UE context the way
// the EAP-5G path would (InitialUEMessage out, DL NAS back).
func bindAMF(u *ctx.UEContext, amfID, ranID int64) {
	u.AMFUeNgapID = &amfID
	u.RANUeNgapID = &ranID
}

// TestRelease_DPDRetransmitExhaustion_SendsOneRequest covers the two
// dead-peer timer paths in one flow — the §2.4 DPD probe goes out,
// its §2.1 retransmission supervision exhausts, teardownDeadPeer
// fires — and asserts exactly one §8.3.2 Release Request with cause
// radio-connection-with-ue-lost.
func TestRelease_DPDRetransmitExhaustion_SendsOneRequest(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	bridge := newFakeBridge()
	h.SetBridge(bridge)
	sender := newFakeSender()
	h.SetSender(sender.send)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.70"), Port: 500}
	u, _, _ := runIKESAInit(t, h, src)
	bindAMF(u, 0xBEEF, 42)

	h.SetTimerConfig(TimerConfig{
		RetransmitBase: 20 * time.Millisecond,
		MaxRetransmit:  1,
		DPDInterval:    25 * time.Millisecond,
	})
	h.markEstablished(u)

	waitFor(t, 3*time.Second, "SA teardown after DPD exhaustion", func() bool {
		return mgr.LookupBySPIi(u.IKEInitiator) == nil
	})

	rels := bridge.snapshotReleases()
	if len(rels) != 1 {
		t.Fatalf("got %d Release Requests, want exactly 1 (TS 38.413 §8.3.2)", len(rels))
	}
	if rels[0].AMFUEID != 0xBEEF || rels[0].RANUEID != 42 {
		t.Errorf("Release Request IDs = (%x, %d), want (BEEF, 42)", rels[0].AMFUEID, rels[0].RANUEID)
	}
	if rels[0].Cause != CauseRadioConnectionWithUELost {
		t.Errorf("cause = %d, want radio-connection-with-ue-lost (21, TS 38.413 §9.3.1.2)", rels[0].Cause)
	}

	// Double release: a stale timer callback landing after teardown
	// must be a no-op (N2Released latched).
	h.teardownDeadPeer(u, "stale duplicate fire")
	if n := len(bridge.snapshotReleases()); n != 1 {
		t.Errorf("stale teardown emitted another Release Request (%d total) — want no-op", n)
	}
}

// TestRelease_HalfOpenExpiry_SendsOneRequest drives the half-open
// guard (IKE_AUTH never completes) into teardownDeadPeer and asserts
// the single radio-connection-with-ue-lost Release Request.
func TestRelease_HalfOpenExpiry_SendsOneRequest(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	bridge := newFakeBridge()
	h.SetBridge(bridge)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.71"), Port: 500}

	// Default (63 s) window during init so slow -race setup can't race
	// the guard; the AMF binding is stamped, then the guard is re-armed
	// with a short window (same package-internal poke the timer tests
	// use).
	u, _, _ := runIKESAInit(t, h, src)
	bindAMF(u, 0xBEEF, 43)
	h.SetTimerConfig(TimerConfig{
		RetransmitBase: 10 * time.Millisecond,
		MaxRetransmit:  1, // window = 10ms·(2²−1) = 30ms
		DPDInterval:    time.Hour,
	})
	h.startHalfOpenGuard(u)

	waitFor(t, 2*time.Second, "half-open expiry teardown", func() bool {
		return mgr.LookupBySPIi(u.IKEInitiator) == nil
	})

	rels := bridge.snapshotReleases()
	if len(rels) != 1 {
		t.Fatalf("got %d Release Requests, want exactly 1 (TS 38.413 §8.3.2)", len(rels))
	}
	if rels[0].Cause != CauseRadioConnectionWithUELost {
		t.Errorf("cause = %d, want radio-connection-with-ue-lost (21)", rels[0].Cause)
	}
}

// TestRelease_PeerDelete_SendsOneRequest_NgranGeneratedCause drives a
// UE-initiated INFORMATIONAL Delete IKE (TS 24.502 §7.4) and asserts
// one Release Request with cause release-due-to-ngran-generated-reason.
func TestRelease_PeerDelete_SendsOneRequest_NgranGeneratedCause(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	bridge := newFakeBridge()
	h.SetBridge(bridge)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.72"), Port: 4500}
	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	bindAMF(u, 0xBEEF, 44)

	delPL := (&ikev2.Delete{ProtocolID: ikev2.ProtocolIKE, SPISize: 0}).Marshal()
	driveInformational(t, h, src, u, ueEnc, ueDec,
		[]ikev2.Payload{{Type: ikev2.PayloadDelete, Data: delPL}}, 1)

	if mgr.LookupBySPIi(u.IKEInitiator) != nil {
		t.Fatal("UE still present after Delete IKE")
	}
	rels := bridge.snapshotReleases()
	if len(rels) != 1 {
		t.Fatalf("got %d Release Requests, want exactly 1 (TS 38.413 §8.3.2)", len(rels))
	}
	if rels[0].Cause != CauseReleaseDueToNgranGeneratedReason {
		t.Errorf("cause = %d, want release-due-to-ngran-generated-reason (3, TS 38.413 §9.3.1.2)", rels[0].Cause)
	}

	// Double release via a second death path on the stale context.
	h.teardownDeadPeer(u, "stale duplicate fire")
	if n := len(bridge.snapshotReleases()); n != 1 {
		t.Errorf("stale teardown emitted another Release Request (%d total) — want no-op", n)
	}
}

// TestRelease_N2Down_TeardownStillCompletes proves the release is
// best-effort: a failing N2 send must neither block nor abort the
// local teardown, and must not be retried.
func TestRelease_N2Down_TeardownStillCompletes(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	bridge := newFakeBridge()
	bridge.releaseErr = net.ErrClosed // N2 association gone
	h.SetBridge(bridge)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.73"), Port: 4500}
	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	bindAMF(u, 0xBEEF, 45)

	delPL := (&ikev2.Delete{ProtocolID: ikev2.ProtocolIKE, SPISize: 0}).Marshal()
	driveInformational(t, h, src, u, ueEnc, ueDec,
		[]ikev2.Payload{{Type: ikev2.PayloadDelete, Data: delPL}}, 1)

	if mgr.LookupBySPIi(u.IKEInitiator) != nil {
		t.Errorf("UE survived teardown because the N2 release failed — must proceed locally")
	}
	if h.lookupTimers(u.UEID) != nil {
		t.Errorf("saTimers entry survived teardown")
	}
	if n := len(bridge.snapshotReleases()); n != 0 {
		t.Errorf("capture recorded %d releases despite injected send failure", n)
	}
}

// TestRelease_NoAMFBinding_LegacyTeardownOnly: a UE that died before
// ever reaching the AMF (no NGAP IDs) tears down exactly as before —
// no Release Request is even attempted.
func TestRelease_NoAMFBinding_LegacyTeardownOnly(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	bridge := newFakeBridge()
	h.SetBridge(bridge)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.74"), Port: 4500}
	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	delPL := (&ikev2.Delete{ProtocolID: ikev2.ProtocolIKE, SPISize: 0}).Marshal()
	driveInformational(t, h, src, u, ueEnc, ueDec,
		[]ikev2.Payload{{Type: ikev2.PayloadDelete, Data: delPL}}, 1)

	if mgr.LookupBySPIi(u.IKEInitiator) != nil {
		t.Errorf("UE still present after Delete IKE")
	}
	if n := len(bridge.snapshotReleases()); n != 0 {
		t.Errorf("Release Request sent for a UE with no AMF binding (%d)", n)
	}
}

// TestRelease_CommandFromAMF_CompleteAndTeardown drives the full
// EAP-5G registration so the handler's onRelease callback is wired,
// then lands an AMF Release Command (§8.3.3) and asserts:
// Release Complete sent, local teardown ran, no §8.3.2 request was
// emitted, and a repeat Command (or stale timer path) is a no-op.
func TestRelease_CommandFromAMF_CompleteAndTeardown(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	bridge := newFakeBridge()
	h.SetBridge(bridge)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.75"), Port: 500}
	u, ueEnc, _ := runIKESAInit(t, h, src)

	// IKE_AUTH#1 (IDi, no AUTH) → EAP-5G session starts.
	if resp := driveIKEAuthInitial(t, h, src, u, ueEnc, 1); resp == nil {
		t.Fatal("IKE_AUTH#1 got no response")
	}

	// IKE_AUTH#2 with EAP-Response/5G-NAS — handler registers the UE
	// with the bridge (incl. onRelease) and blocks on WaitDLNAS, so
	// drive it from a goroutine and answer via the bridge.
	eapResp := eap5g.Build5GNASResponse(2, []byte("\x7e\x00\x41fake-reg"), nil, nil)
	authReq2, err := ueEnc.EncryptedMessage(ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator,
		MessageID:    2,
	}, nil, []ikev2.Payload{{Type: ikev2.PayloadEAP, Data: eapResp}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := h.Handle(authReq2, src)
		done <- err
	}()
	var ranID uint32
	select {
	case sent := <-bridge.initial:
		ranID = sent.RANUEID
		bridge.fire(ranID, []byte("\x7e\x00\x56fake-auth-req"), 0xBEEF)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for InitialUEMessage")
	}
	if err := <-done; err != nil {
		t.Fatalf("IKE_AUTH#2: %v", err)
	}

	// AMF orders the release.
	if !bridge.fireRelease(ranID, 0xBEEF) {
		t.Fatal("onRelease callback not registered")
	}
	if bridge.completes != 1 {
		t.Errorf("Release Complete count = %d, want 1 (TS 38.413 §8.3.3.2)", bridge.completes)
	}
	if mgr.LookupBySPIi(u.IKEInitiator) != nil {
		t.Errorf("UE still present after Release Command teardown")
	}
	if h.lookupTimers(u.UEID) != nil {
		t.Errorf("saTimers entry survived Release Command teardown")
	}
	if n := len(bridge.snapshotReleases()); n != 0 {
		t.Errorf("%d Release Requests sent for an AMF-initiated release — must be none", n)
	}

	// Repeat Command: the UE was unregistered from the bridge during
	// teardown, so nothing routes (the n2.Manager answers Complete
	// directly in production — see its dispatch test).
	if bridge.fireRelease(ranID, 0xBEEF) {
		t.Errorf("release callback still registered after teardown")
	}
	// Stale SA-death path on the released context: no §8.3.2 request.
	h.teardownDeadPeer(u, "stale duplicate fire")
	if n := len(bridge.snapshotReleases()); n != 0 {
		t.Errorf("stale teardown after Release Command emitted %d Release Requests — want none", n)
	}
}
