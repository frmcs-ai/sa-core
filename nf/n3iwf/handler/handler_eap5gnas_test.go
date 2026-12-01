// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/eap5g"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
)

// TestHandle_EAP5GNAS_RoundTripViaBridge drives the full flow:
//   1. UE → IKE_SA_INIT
//   2. UE → IKE_AUTH (IDi, no AUTH) → handler responds IDr + EAP-Request/5G-Start
//   3. UE → IKE_AUTH (EAP-Response/5G-NAS with NAS-PDU) → handler:
//        - decodes EAP-5G
//        - calls bridge.SendInitialUEMessage with the NAS-PDU
//        - blocks on UE.WaitDLNAS
//   4. Test fires the bridge's OnDL callback with a fake AMF NAS-PDU
//   5. Handler completes the IKE_AUTH response wrapping AMF's NAS as
//      EAP-Request/5G-NAS
//
// Asserts: the handler hands the bridge the right NAS bytes; the
// IKE_AUTH response carries a well-formed EAP-Request/5G-NAS whose
// inner NAS-PDU equals what the fake AMF supplied.
func TestHandle_EAP5GNAS_RoundTripViaBridge(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	bridge := newFakeBridge()
	h.SetBridge(bridge)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 500}

	// Phase 1: drive IKE_SA_INIT.
	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	// Phase 2: drive the initial IKE_AUTH (IDi only) so the handler
	// emits IDr + EAP-Request/5G-Start and the UE moves to StateEAP5G.
	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0xC0, 0xFF, 0xEE, 0x42}}
	authReq, err := ueEnc.EncryptedMessage(ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator,
		MessageID:    1,
	}, nil, []ikev2.Payload{{Type: ikev2.PayloadIDi, Data: idi.Marshal()}})
	if err != nil {
		t.Fatalf("UE encrypt IKE_AUTH#1: %v", err)
	}
	if _, err := h.Handle(authReq, src); err != nil {
		t.Fatalf("handler IKE_AUTH#1: %v", err)
	}
	if u.State != ctx.StateEAP5G {
		t.Fatalf("post-IKE_AUTH#1 state = %s, want EAP_5G", u.State)
	}

	// Phase 3: build IKE_AUTH#2 carrying an EAP-Response/5G-NAS with
	// a fake Registration Request. Drive it from a goroutine because
	// h.Handle() blocks until the bridge fires OnDL.
	uplinkNAS := []byte("\x7e\x00\x41\x79\x00fake-registration-request-from-ue")
	eapResp := eap5g.Build5GNASResponse(2, uplinkNAS, nil, nil)
	authReq2, err := ueEnc.EncryptedMessage(ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator,
		MessageID:    2,
	}, nil, []ikev2.Payload{{Type: ikev2.PayloadEAP, Data: eapResp}})
	if err != nil {
		t.Fatalf("UE encrypt IKE_AUTH#2: %v", err)
	}

	// Race-y: the handler will block on u.WaitDLNAS until we fire the
	// bridge's OnDL callback. Run h.Handle in a goroutine.
	respCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		out, err := h.Handle(authReq2, src)
		if err != nil {
			errCh <- err
			return
		}
		respCh <- out
	}()

	// Phase 4: wait for the handler to call SendInitialUEMessage,
	// then fire OnDL with a fake AMF NAS-PDU.
	dlNAS := []byte("\x7e\x00\x56fake-authentication-request-from-amf")
	select {
	case sent := <-bridge.initial:
		if sent.RANUEID == 0 {
			t.Errorf("bridge: ranUEID should be allocated, got 0")
		}
		if !bytes.Equal(sent.NAS, uplinkNAS) {
			t.Errorf("bridge: forwarded NAS-PDU != UE-side NAS-PDU\n got=%x\n want=%x",
				sent.NAS, uplinkNAS)
		}
		if !sent.IP.Equal(net.ParseIP("203.0.113.7")) {
			t.Errorf("bridge: UE outer IP = %s, want 203.0.113.7", sent.IP)
		}
		// Fire OnDL with AMF AMFUENGAPID = 0xDEADBEEF and the fake
		// downlink NAS bytes.
		bridge.fire(sent.RANUEID, dlNAS, 0xDEADBEEF)
	case err := <-errCh:
		t.Fatalf("Handle IKE_AUTH#2: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for bridge.SendInitialUEMessage")
	}

	// Phase 5: read the IKE_AUTH#2 response and verify it wraps the
	// AMF NAS-PDU as EAP-Request/5G-NAS.
	var raw []byte
	select {
	case raw = <-respCh:
	case err := <-errCh:
		t.Fatalf("handler returned error: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for IKE_AUTH#2 response")
	}

	respHdr, _, innerResp, err := ueDec.DecryptMessage(raw)
	if err != nil {
		t.Fatalf("UE decrypt IKE_AUTH#2 response: %v", err)
	}
	if !respHdr.IsResponse() {
		t.Errorf("Response flag not set")
	}
	if respHdr.MessageID != 2 {
		t.Errorf("MessageID = %d, want 2 (echoes request)", respHdr.MessageID)
	}
	eapP := ikev2.Find(innerResp, ikev2.PayloadEAP)
	if eapP == nil {
		t.Fatalf("response missing EAP payload")
	}
	parsed, err := eap5g.Parse(eapP.Data)
	if err != nil {
		t.Fatalf("EAP-5G parse: %v", err)
	}
	if parsed.MessageID != eap5g.MsgIDNAS {
		t.Errorf("inner Message-Id = %d, want %d (5G-NAS-Id)", parsed.MessageID, eap5g.MsgIDNAS)
	}
	if !bytes.Equal(parsed.NASPDU, dlNAS) {
		t.Errorf("inner NAS-PDU != AMF DL NAS\n got=%x\n want=%x", parsed.NASPDU, dlNAS)
	}

	// Verify AMFUeNgapID got populated by the OnDL callback.
	if u.AMFUeNgapID == nil || uint64(*u.AMFUeNgapID) != 0xDEADBEEF {
		t.Errorf("AMFUeNgapID = %v, want 0xDEADBEEF", u.AMFUeNgapID)
	}
}

// TestHandle_EAP5GNAS_ICSEvent_StashesKnhAndAcks drives the ICS
// callback path: after the UE forwards an EAP-Response/5G-NAS, the
// AMF responds with an InitialContextSetupRequest carrying the
// 32-octet Knh + a piggybacked NAS (Registration Accept). The
// handler must:
//   - stash Knh + AMFUENGAPID on the UE context (for task-#20 IPsec
//     key derivation),
//   - call SendInitialContextSetupResponse via the bridge,
//   - push the piggybacked NAS into WaitDLNAS so the in-flight
//     IKE_AUTH response wraps it as EAP-Request/5G-NAS.
func TestHandle_EAP5GNAS_ICSEvent_StashesKnhAndAcks(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	bridge := newFakeBridge()
	h.SetBridge(bridge)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	// IKE_AUTH#1 → state EAP_5G.
	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0x01, 0x02, 0x03, 0x04}}
	req1, _ := ueEnc.EncryptedMessage(ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth, Flags: ikev2.FlagInitiator, MessageID: 1,
	}, nil, []ikev2.Payload{{Type: ikev2.PayloadIDi, Data: idi.Marshal()}})
	if _, err := h.Handle(req1, src); err != nil {
		t.Fatalf("Handle #1: %v", err)
	}

	// IKE_AUTH#2 carrying EAP-Response/5G-NAS — handler will block.
	uplink := []byte("\x7e\x00\x41fake-reg-req")
	eapResp := eap5g.Build5GNASResponse(2, uplink, nil, nil)
	req2, _ := ueEnc.EncryptedMessage(ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth, Flags: ikev2.FlagInitiator, MessageID: 2,
	}, nil, []ikev2.Payload{{Type: ikev2.PayloadEAP, Data: eapResp}})

	respCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		out, err := h.Handle(req2, src)
		if err != nil {
			errCh <- err
			return
		}
		respCh <- out
	}()

	// Wait for SendInitialUEMessage, then fire OnICS instead of OnDL
	// (the AMF chose to ship the Initial Context Setup with a
	// piggybacked Registration Accept rather than a separate DL NAS).
	knh := bytes.Repeat([]byte{0xA5}, 32)
	piggyback := []byte("\x7e\x00\x42fake-registration-accept")
	select {
	case sent := <-bridge.initial:
		if sent.RANUEID == 0 {
			t.Errorf("ranUEID = 0, want allocated")
		}
		bridge.fireICS(sent.RANUEID, 0xCAFEBABE, knh, piggyback)
	case err := <-errCh:
		t.Fatalf("Handle #2: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for SendInitialUEMessage")
	}

	// Verify the IKE_AUTH#2 response carries EAP-Success (RFC 3748
	// §4.2 — Code=3, 4 octets) per TS 24.502 §7.3.2.2: once the
	// AMF lands ICS the EAP-5G method has yielded a key, so the
	// EAP server (N3IWF) replies with Success rather than another
	// EAP-Request/5G-NAS.
	var raw []byte
	select {
	case raw = <-respCh:
	case err := <-errCh:
		t.Fatalf("handler returned error: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for IKE_AUTH#2 response")
	}
	_, _, innerResp, err := ueDec.DecryptMessage(raw)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	eapP := ikev2.Find(innerResp, ikev2.PayloadEAP)
	if eapP == nil {
		t.Fatalf("response missing EAP payload")
	}
	if len(eapP.Data) != 4 || eapP.Data[0] != eap5g.CodeSuccess {
		t.Fatalf("EAP packet = %x, want 4-byte EAP-Success (Code=3, RFC 3748 §4.2)", eapP.Data)
	}
	if eapP.Data[2] != 0 || eapP.Data[3] != 4 {
		t.Errorf("EAP Length bytes = %02x%02x, want 0004", eapP.Data[2], eapP.Data[3])
	}
	// Piggybacked NAS must be held on the UE for later delivery on
	// the signalling SA, not delivered in this EAP-Success packet.
	if !bytes.Equal(u.PendingDLNAS, piggyback) {
		t.Errorf("PendingDLNAS = %x, want piggybacked %x (TS 24.502 §7.3.2.2)",
			u.PendingDLNAS, piggyback)
	}
	if u.State != ctx.StateEAPSuccess {
		t.Errorf("UE state = %s, want %s after EAP-Success", u.State, ctx.StateEAPSuccess)
	}

	// Verify side-effects on the UE context.
	if !bytes.Equal(u.Knh, knh) {
		t.Errorf("UE.Knh not stashed: got %x", u.Knh)
	}
	if u.AMFUeNgapID == nil || uint64(*u.AMFUeNgapID) != 0xCAFEBABE {
		t.Errorf("AMFUeNgapID = %v, want 0xCAFEBABE", u.AMFUeNgapID)
	}
	bridge.mu.Lock()
	icsResps := bridge.icsResps
	bridge.mu.Unlock()
	if icsResps != 1 {
		t.Errorf("ICS Response sends = %d, want 1", icsResps)
	}
}

func TestHandle_EAP5GNAS_NoBridge_RejectsWithAuthFail(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	// Deliberately no bridge.
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	// Drive IKE_AUTH#1 to advance to StateEAP5G.
	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0x01, 0x02, 0x03, 0x04}}
	req1, _ := ueEnc.EncryptedMessage(ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth, Flags: ikev2.FlagInitiator, MessageID: 1,
	}, nil, []ikev2.Payload{{Type: ikev2.PayloadIDi, Data: idi.Marshal()}})
	if _, err := h.Handle(req1, src); err != nil {
		t.Fatalf("Handle #1: %v", err)
	}

	// Now IKE_AUTH#2 with EAP-Response/5G-NAS — no bridge means we
	// must respond with AUTHENTICATION_FAILED Notify.
	eapResp := eap5g.Build5GNASResponse(2, []byte{0x7e, 0x00, 0x41}, nil, nil)
	req2, _ := ueEnc.EncryptedMessage(ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth, Flags: ikev2.FlagInitiator, MessageID: 2,
	}, nil, []ikev2.Payload{{Type: ikev2.PayloadEAP, Data: eapResp}})

	resp, err := h.Handle(req2, src)
	if err != nil {
		t.Fatalf("Handle #2: %v", err)
	}
	_, _, inner, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	notP := ikev2.Find(inner, ikev2.PayloadNotify)
	if notP == nil {
		t.Fatalf("expected Notify payload")
	}
	n, err := ikev2.ParseNotify(notP.Data)
	if err != nil {
		t.Fatalf("ParseNotify: %v", err)
	}
	if n.Type != ikev2.NotifyAuthenticationFailed {
		t.Errorf("Notify type = %d, want AUTHENTICATION_FAILED", n.Type)
	}
}

// ─── fakeBridge — test-only NASBridge ─────────────────────────────

type fakeBridge struct {
	mu       sync.Mutex
	nextID   uint32
	cb       map[uint32]func(nas []byte, amfID uint64)
	cbICS    map[uint32]func(amfID uint64, knh []byte, nas []byte)
	cbRel    map[uint32]func(amfID uint64)
	initial  chan initialSent
	icsResps int

	// UE Context Release capture (TS 38.413 §8.3.2/§8.3.3).
	releaseErr error         // injected SendUEContextReleaseRequest failure ("N2 down")
	releases   []releaseSent // every §8.3.2 request the handler emitted
	completes  int           // §8.3.3.2 Release Complete count
}

type releaseSent struct {
	AMFUEID uint64
	RANUEID uint32
	Cause   int64
}

type initialSent struct {
	RANUEID uint32
	NAS     []byte
	IP      net.IP
	Port    uint16
}

func newFakeBridge() *fakeBridge {
	return &fakeBridge{
		nextID:  1,
		cb:      map[uint32]func([]byte, uint64){},
		cbICS:   map[uint32]func(uint64, []byte, []byte){},
		cbRel:   map[uint32]func(uint64){},
		initial: make(chan initialSent, 1),
	}
}

func (b *fakeBridge) AllocateRANUEID() uint32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	id := b.nextID
	b.nextID++
	return id
}

func (b *fakeBridge) RegisterUE(ranUEID uint32,
	onDL func(nas []byte, amfUEID uint64),
	onICS func(amfUEID uint64, knh []byte, piggybackedNAS []byte),
	onRelease func(amfUEID uint64)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cb[ranUEID] = onDL
	b.cbICS[ranUEID] = onICS
	b.cbRel[ranUEID] = onRelease
}

func (b *fakeBridge) UnregisterUE(ranUEID uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.cb, ranUEID)
	delete(b.cbICS, ranUEID)
	delete(b.cbRel, ranUEID)
}

func (b *fakeBridge) SendInitialUEMessage(ranUEID uint32, nas []byte, ueIP net.IP, uePort uint16, plmn []byte) error {
	b.initial <- initialSent{RANUEID: ranUEID, NAS: append([]byte(nil), nas...), IP: ueIP, Port: uePort}
	return nil
}

func (b *fakeBridge) SendUplinkNAS(amfUEID uint64, ranUEID uint32, nas []byte, ueIP net.IP, uePort uint16) error {
	return nil
}

func (b *fakeBridge) SendInitialContextSetupResponse(amfUEID uint64, ranUEID uint32) error {
	b.mu.Lock()
	b.icsResps++
	b.mu.Unlock()
	return nil
}

func (b *fakeBridge) SendUEContextReleaseRequest(amfUEID uint64, ranUEID uint32, cause int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.releaseErr != nil {
		return b.releaseErr
	}
	b.releases = append(b.releases, releaseSent{AMFUEID: amfUEID, RANUEID: ranUEID, Cause: cause})
	return nil
}

func (b *fakeBridge) SendUEContextReleaseComplete(amfUEID uint64, ranUEID uint32) error {
	b.mu.Lock()
	b.completes++
	b.mu.Unlock()
	return nil
}

func (b *fakeBridge) snapshotReleases() []releaseSent {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]releaseSent(nil), b.releases...)
}

// fireRelease simulates the AMF landing a UE Context Release Command
// (TS 38.413 §8.3.3) for ranUEID. Returns false when no callback is
// registered (UE already unregistered — the double-release case).
func (b *fakeBridge) fireRelease(ranUEID uint32, amfID uint64) bool {
	b.mu.Lock()
	cb := b.cbRel[ranUEID]
	b.mu.Unlock()
	if cb == nil {
		return false
	}
	cb(amfID)
	return true
}

func (b *fakeBridge) fire(ranUEID uint32, nas []byte, amfID uint64) {
	b.mu.Lock()
	cb := b.cb[ranUEID]
	b.mu.Unlock()
	if cb != nil {
		cb(nas, amfID)
	}
}

// fireICS simulates the AMF landing an InitialContextSetupRequest
// for ranUEID. Equivalent to BridgeAdapter's internal callback.
func (b *fakeBridge) fireICS(ranUEID uint32, amfID uint64, knh, piggybackedNAS []byte) {
	b.mu.Lock()
	cb := b.cbICS[ranUEID]
	b.mu.Unlock()
	if cb != nil {
		cb(amfID, knh, piggybackedNAS)
	}
}
