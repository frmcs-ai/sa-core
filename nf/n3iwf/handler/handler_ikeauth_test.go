// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

import (
	"net"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
)

// runIKESAInit drives one full §1.2 IKE_SA_INIT exchange against
// the handler and returns: the manager's per-UE context (so the
// test can inspect derived state), plus UE-side cipher suites for
// the IKE_AUTH round-trip. UE-side suites are deliberately the
// "swap" of N3IWF's: the UE encrypts with the responder's keys
// (SK_er+SK_ar would be wrong — actually with the *initiator*
// direction keys SK_ei+SK_ai, since the UE IS the initiator). See
// RFC 7296 §2.14 verbatim about the two directions.
func runIKESAInit(t *testing.T, h *Handler, src *net.UDPAddr) (
	u *ctx.UEContext, ueEncSuite, ueDecSuite *ikev2.CipherSuite,
) {
	t.Helper()
	msg, ueSPIi, dh, uePriv, _, ueNonce := buildUEInit(t)
	resp, err := h.Handle(msg, src)
	if err != nil {
		t.Fatalf("Handle IKE_SA_INIT: %v", err)
	}
	respHdr, _ := ikev2.ParseHeader(resp)
	pls, _ := ikev2.ParsePayloads(resp[ikev2.HeaderLen:], respHdr.NextPayload)
	keP := ikev2.Find(pls, ikev2.PayloadKE)
	keR, _ := ikev2.ParseKE(keP.Data)
	nonceP := ikev2.Find(pls, ikev2.PayloadNonce)
	nonceR, _ := ikev2.ParseNonce(nonceP.Data)

	gIR, err := dh.SharedSecret(uePriv, keR.Public)
	if err != nil {
		t.Fatalf("UE-side DH: %v", err)
	}
	prf, _ := ikev2.NewPRF(ikev2.PRF_HMAC_SHA256)
	keys, err := prf.DeriveIKESAKeys(ueNonce, []byte(nonceR), gIR,
		ueSPIi, respHdr.SPIr, 32, 32)
	if err != nil {
		t.Fatalf("UE DeriveIKESAKeys: %v", err)
	}
	// UE encrypts UE→N3IWF using SK_ei + SK_ai (RFC 7296 §2.14).
	ueEncSuite, err = ikev2.NewAESCBC_HMACSHA256_128(keys.SK_ei, keys.SK_ai)
	if err != nil {
		t.Fatal(err)
	}
	// UE decrypts N3IWF→UE using SK_er + SK_ar.
	ueDecSuite, err = ikev2.NewAESCBC_HMACSHA256_128(keys.SK_er, keys.SK_ar)
	if err != nil {
		t.Fatal(err)
	}
	u = h.mgr.LookupBySPIi(ueSPIi)
	return u, ueEncSuite, ueDecSuite
}

func TestHandle_IKEAuth_HappyPath_EAP5GStart(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	// Build the UE's IKE_AUTH request per TS 24.502 §7.3.2.1:
	//   IDi = ID_KEY_ID with random value
	//   no AUTH payload
	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0xC0, 0xFF, 0xEE, 0x42}}
	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadIDi, Data: idi.Marshal()},
	}
	reqHdr := ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator,
		MessageID:    1, // §2.2: IKE_AUTH is message #1 after IKE_SA_INIT
	}
	authReq, err := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	if err != nil {
		t.Fatalf("UE encrypt IKE_AUTH: %v", err)
	}

	// Drive the handler.
	resp, err := h.Handle(authReq, src)
	if err != nil {
		t.Fatalf("handler IKE_AUTH: %v", err)
	}
	if resp == nil {
		t.Fatalf("handler returned nil response")
	}

	// UE decrypts the SK-wrapped response and verifies layout per
	// TS 24.502 §7.3.2.1: IDr + EAP-Request/5G-Start.
	respHdr, _, innerResp, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("UE decrypt IKE_AUTH response: %v", err)
	}
	if !respHdr.IsResponse() {
		t.Errorf("Response flag not set on IKE_AUTH response (RFC 7296 §3.1)")
	}
	if respHdr.ExchangeType != ikev2.ExchangeIKEAuth {
		t.Errorf("ExchangeType = %d, want %d", respHdr.ExchangeType, ikev2.ExchangeIKEAuth)
	}
	if respHdr.MessageID != 1 {
		t.Errorf("MessageID = %d, want 1 (echoes request)", respHdr.MessageID)
	}

	idrP := ikev2.Find(innerResp, ikev2.PayloadIDr)
	if idrP == nil {
		t.Fatalf("response missing IDr payload (TS 24.502 §7.3.2.1)")
	}
	idr, err := ikev2.ParseID(idrP.Data)
	if err != nil {
		t.Fatalf("ParseID: %v", err)
	}
	if idr.Type != ikev2.IDTypeFQDN || string(idr.Data) != "n3iwf.test.local" {
		t.Errorf("IDr = %d/%s, want FQDN/n3iwf.test.local (§7.3.2.1 NOTE: 'IP address or FQDN of the N3IWF')",
			idr.Type, idr.Data)
	}

	eapP := ikev2.Find(innerResp, ikev2.PayloadEAP)
	if eapP == nil {
		t.Fatalf("response missing EAP payload (TS 24.502 §7.3.2.1)")
	}
	// Validate the EAP-Request/5G-Start shape per §9.3.2.2.1.
	if len(eapP.Data) < 14 {
		t.Fatalf("EAP packet too short (%d)", len(eapP.Data))
	}
	if eapP.Data[0] != 1 {
		t.Errorf("EAP Code = %d, want 1 (Request, RFC 3748 §4.1)", eapP.Data[0])
	}
	if eapP.Data[4] != 254 {
		t.Errorf("EAP Type = %d, want 254 (Expanded, RFC 3748 §5.7)", eapP.Data[4])
	}
	// Vendor-Id at 5..7 must be 00 28 AF (= 10415 dec, TS 24.502 §9.3.2.2.1).
	if eapP.Data[5] != 0x00 || eapP.Data[6] != 0x28 || eapP.Data[7] != 0xAF {
		t.Errorf("Vendor-Id wire bytes = %x, want 00 28 AF (3GPP, decimal 10415)",
			eapP.Data[5:8])
	}
	// Message-Id at offset 12 must be 1 (5G-Start-Id, §9.3.2.2.1).
	if eapP.Data[12] != 1 {
		t.Errorf("EAP-5G Message-Id = %d, want 1 (5G-Start-Id, §9.3.2.2.1)",
			eapP.Data[12])
	}

	// State must have advanced to EAP_5G.
	if u.State != ctx.StateEAP5G {
		t.Errorf("UE state = %s, want %s (TS 24.502 §7.3.3 — EAP-5G session in progress)",
			u.State, ctx.StateEAP5G)
	}
}

func TestHandle_IKEAuth_AUTHPayloadPresent_RejectedWithAUTHFAIL(t *testing.T) {
	// TS 24.502 §7.3.2.1 says the UE MUST omit the AUTH payload to
	// signal "use EAP". A peer that sends AUTH is asking for
	// non-EAP authentication, which we reject.
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.8"), Port: 500}
	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	auth := &ikev2.Auth{Method: ikev2.AuthSharedKeyMIC, Data: []byte{0xAA, 0xBB}}
	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0xDE, 0xAD}}
	inner := []ikev2.Payload{
		{Type: ikev2.PayloadIDi, Data: idi.Marshal()},
		{Type: ikev2.PayloadAUTH, Data: auth.Marshal()},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth, Flags: ikev2.FlagInitiator, MessageID: 1,
	}
	authReq, err := ueEnc.EncryptedMessage(reqHdr, nil, inner)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(authReq, src)
	if err != nil {
		t.Fatalf("handler IKE_AUTH: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected error notify response")
	}
	_, _, innerResp, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("UE decrypt: %v", err)
	}
	notP := ikev2.Find(innerResp, ikev2.PayloadNotify)
	if notP == nil {
		t.Fatalf("response missing Notify payload")
	}
	n, _ := ikev2.ParseNotify(notP.Data)
	if n.Type != ikev2.NotifyAuthenticationFailed {
		t.Errorf("notify type = %d, want AUTHENTICATION_FAILED (%d)",
			n.Type, ikev2.NotifyAuthenticationFailed)
	}
}
