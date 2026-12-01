// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

import (
	"crypto/rand"
	"net"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/userplane"
)

// drives an INFORMATIONAL request from the UE side after a completed
// IKE_SA_INIT. Returns the SK-decrypted inner payloads.
func driveInformational(t *testing.T, h *Handler, src *net.UDPAddr,
	u *ctx.UEContext, ueEnc, ueDec *ikev2.CipherSuite,
	innerReq []ikev2.Payload, msgID uint32) []ikev2.Payload {
	t.Helper()
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeInformational,
		Flags:        ikev2.FlagInitiator, MessageID: msgID,
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	if err != nil {
		t.Fatalf("UE encrypt INFORMATIONAL: %v", err)
	}
	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if resp == nil {
		return nil
	}
	_, _, inner, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("UE decrypt: %v", err)
	}
	return inner
}

func TestHandle_Informational_DeleteIKE_TearsDownUE(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	registry := userplane.NewRegistry()
	h.SetRegistry(registry)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.40"), Port: 4500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	// Stash a child SA + register a fake bridge so we can confirm
	// the cleanup wipes both.
	childSPI := uint32(0xCAFEBEEF)
	u.ChildSAs = append(u.ChildSAs, ctx.ChildSA{SPIIn: childSPI})
	encr := make([]byte, 32)
	integ := make([]byte, 32)
	rand.Read(encr)
	rand.Read(integ)
	bridge, err := userplane.NewBridge(childSPI, 0xDEADBEEF, encr, integ, encr, integ, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Add(bridge); err != nil {
		t.Fatal(err)
	}

	// Send INFORMATIONAL with Delete IKE.
	delPL := (&ikev2.Delete{ProtocolID: ikev2.ProtocolIKE, SPISize: 0}).Marshal()
	driveInformational(t, h, src, u, ueEnc, ueDec,
		[]ikev2.Payload{{Type: ikev2.PayloadDelete, Data: delPL}}, 1)

	if mgr.LookupBySPIi(u.IKEInitiator) != nil {
		t.Errorf("UE still present in manager after Delete IKE")
	}
	if registry.LookupBySPI(childSPI) != nil {
		t.Errorf("child SA still in registry after IKE teardown")
	}
}

func TestHandle_Informational_DeleteESP_RemovesOnlyMatchingChildSA(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	registry := userplane.NewRegistry()
	h.SetRegistry(registry)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.41"), Port: 4500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	// Two child SAs.
	u.ChildSAs = []ctx.ChildSA{
		{SPIIn: 0x11111111, Signalling: true},
		{SPIIn: 0x22222222},
	}
	encr := make([]byte, 32)
	integ := make([]byte, 32)
	rand.Read(encr)
	rand.Read(integ)
	bridge, _ := userplane.NewBridge(0x22222222, 0x99999999, encr, integ, encr, integ, 1, 2)
	registry.Add(bridge)

	// Send Delete ESP with just SPI 0x22222222.
	d := &ikev2.Delete{
		ProtocolID: ikev2.ProtocolESP, SPISize: 4,
		SPIs: [][]byte{{0x22, 0x22, 0x22, 0x22}},
	}
	driveInformational(t, h, src, u, ueEnc, ueDec,
		[]ikev2.Payload{{Type: ikev2.PayloadDelete, Data: d.Marshal()}}, 1)

	// UE should still be alive — only one child SA was deleted.
	if mgr.LookupBySPIi(u.IKEInitiator) == nil {
		t.Fatal("UE removed by ESP-only Delete — should only IKE Delete tear it down")
	}
	if len(u.ChildSAs) != 1 {
		t.Errorf("ChildSAs has %d entries, want 1 (the signalling SA should remain)",
			len(u.ChildSAs))
	}
	if u.ChildSAs[0].SPIIn != 0x11111111 {
		t.Errorf("wrong SA survived: %x, want 11111111", u.ChildSAs[0].SPIIn)
	}
	if registry.LookupBySPI(0x22222222) != nil {
		t.Errorf("deleted SA still in registry")
	}
}

func TestHandle_Informational_EmptyKeepalive_AcksWithoutChange(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.42"), Port: 4500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	// Empty INFORMATIONAL is the §1 liveness check. The handler's
	// SK encryption requires at least one inner payload, so the UE
	// (per RFC 7296 §1) sends a single zero Notify.
	resp := driveInformational(t, h, src, u, ueEnc, ueDec,
		[]ikev2.Payload{{Type: ikev2.PayloadNotify, Data: (&ikev2.Notify{}).Marshal()}}, 1)
	if len(resp) == 0 {
		t.Fatal("INFORMATIONAL keepalive returned no inner payloads")
	}
	if mgr.LookupBySPIi(u.IKEInitiator) == nil {
		t.Errorf("keepalive unexpectedly tore down UE")
	}
}
