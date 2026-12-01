// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

import (
	"crypto/rand"
	"net"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
)

// buildUEInit synthesises a valid IKE_SA_INIT request from a UE
// using the same RFC 7296 primitives. Returns the bytes plus the
// UE-side state we need later to derive keys + check the response.
func buildUEInit(t *testing.T) (msg []byte, ueSPIi [8]byte, dh *ikev2.DH,
	uePriv []byte, uePub []byte, ueNonce []byte) {
	t.Helper()
	rand.Read(ueSPIi[:])
	if ueSPIi == [8]byte{} {
		ueSPIi[0] = 1
	}

	d, err := ikev2.NewDH(ikev2.DH_MODP_2048)
	if err != nil {
		t.Fatal(err)
	}
	priv, pub, err := d.GenerateLocal()
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)

	sa := &ikev2.SA{Proposals: []ikev2.Proposal{ikev2.IKEDefaultProposal()}}
	pls := []ikev2.Payload{
		{Type: ikev2.PayloadSA, Data: sa.Marshal()},
		{Type: ikev2.PayloadKE, Data: (&ikev2.KE{DHGroup: ikev2.DH_MODP_2048, Public: pub}).Marshal()},
		{Type: ikev2.PayloadNonce, Data: nonce},
	}
	body, first := ikev2.MarshalPayloads(pls)

	hdr := &ikev2.Header{
		SPIi:         ueSPIi,
		SPIr:         [8]byte{}, // §3.1 zero in initial request
		NextPayload:  first,
		ExchangeType: ikev2.ExchangeIKESAInit,
		Flags:        ikev2.FlagInitiator,
		MessageID:    0,
		Length:       uint32(ikev2.HeaderLen + len(body)),
	}
	msg = append(ikev2.MarshalHeader(hdr), body...)
	return msg, ueSPIi, d, priv, pub, nonce
}

func TestHandle_IKESAInit_HappyPath(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")

	msg, ueSPIi, dh, uePriv, _, ueNonce := buildUEInit(t)
	_ = ueNonce

	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 500}
	resp, err := h.Handle(msg, src)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if resp == nil {
		t.Fatalf("Handle returned nil response")
	}

	respHdr, err := ikev2.ParseHeader(resp)
	if err != nil {
		t.Fatalf("ParseHeader response: %v", err)
	}
	if respHdr.SPIi != ueSPIi {
		t.Errorf("response SPIi = %x, want %x", respHdr.SPIi, ueSPIi)
	}
	if respHdr.SPIr == ([8]byte{}) {
		t.Errorf("response SPIr is zero (RFC 7296 §3.1: responder must mint a fresh non-zero SPI)")
	}
	if !respHdr.IsResponse() {
		t.Errorf("Response flag not set (RFC 7296 §3.1)")
	}
	if respHdr.IsInitiator() {
		t.Errorf("Initiator flag spuriously set on responder message")
	}

	// Walk the response payload chain — must be SA, KE, Nonce.
	pls, err := ikev2.ParsePayloads(resp[ikev2.HeaderLen:], respHdr.NextPayload)
	if err != nil {
		t.Fatalf("ParsePayloads: %v", err)
	}
	if len(pls) != 3 {
		t.Fatalf("got %d response payloads, want 3 (SA, KE, Nonce)", len(pls))
	}

	keP := ikev2.Find(pls, ikev2.PayloadKE)
	if keP == nil {
		t.Fatalf("response missing KE payload")
	}
	keR, err := ikev2.ParseKE(keP.Data)
	if err != nil {
		t.Fatalf("ParseKE: %v", err)
	}
	nonceP := ikev2.Find(pls, ikev2.PayloadNonce)
	if nonceP == nil {
		t.Fatalf("response missing Nonce payload")
	}
	nonceR, err := ikev2.ParseNonce(nonceP.Data)
	if err != nil {
		t.Fatalf("ParseNonce: %v", err)
	}

	// Run §2.14 keying on BOTH sides and verify the seven derived
	// keys agree — the only way they can is if the responder used
	// the same Ni|Nr + g^ir + SPIs, i.e. the §2.10/§2.14 chain works
	// end-to-end.
	gIR_ue, err := dh.SharedSecret(uePriv, keR.Public)
	if err != nil {
		t.Fatalf("UE-side DH: %v", err)
	}

	prf, _ := ikev2.NewPRF(ikev2.PRF_HMAC_SHA256)
	ueKeys, err := prf.DeriveIKESAKeys(ueNonce, []byte(nonceR), gIR_ue,
		ueSPIi, respHdr.SPIr, 32, 32)
	if err != nil {
		t.Fatalf("UE DeriveIKESAKeys: %v", err)
	}
	u := mgr.LookupBySPIi(ueSPIi)
	if u == nil {
		t.Fatalf("manager has no context for SPIi=%x after IKE_SA_INIT", ueSPIi)
	}
	if u.State != ctx.StateIKEInit {
		t.Errorf("state = %s, want %s after IKE_SA_INIT", u.State, ctx.StateIKEInit)
	}
	// All seven keys must agree byte-exact.
	checks := []struct {
		name string
		ue   []byte
		n3   []byte
	}{
		{"SK_d", ueKeys.SK_d, u.Keys.SK_d},
		{"SK_ai", ueKeys.SK_ai, u.Keys.SK_ai},
		{"SK_ar", ueKeys.SK_ar, u.Keys.SK_ar},
		{"SK_ei", ueKeys.SK_ei, u.Keys.SK_ei},
		{"SK_er", ueKeys.SK_er, u.Keys.SK_er},
		{"SK_pi", ueKeys.SK_pi, u.Keys.SK_pi},
		{"SK_pr", ueKeys.SK_pr, u.Keys.SK_pr},
	}
	for _, c := range checks {
		if !bytesEqual(c.ue, c.n3) {
			t.Errorf("%s mismatch between UE and N3IWF derivation (RFC 7296 §2.14)",
				c.name)
		}
	}
}

func TestHandle_IKESAInit_BadDHGroup_RejectedWithINVALID_KE(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")

	// Build a malformed init: SA proposes MODP-2048 but KE carries
	// MODP-3072 group. Per RFC 7296 §3.4 the responder MUST reply
	// with INVALID_KE_PAYLOAD.
	msg, _, _, _, pub, nonce := buildUEInit(t)
	// Patch the KE payload's DH Group field. Walk the payload chain
	// to find KE.
	hdr, _ := ikev2.ParseHeader(msg)
	pls, _ := ikev2.ParsePayloads(msg[ikev2.HeaderLen:], hdr.NextPayload)
	off := ikev2.HeaderLen
	for _, p := range pls {
		if p.Type == ikev2.PayloadKE {
			// KE generic header at off ⇒ KE payload data starts at
			// off+PayloadHeaderLen, first 2 bytes are DH Group.
			msg[off+ikev2.PayloadHeaderLen] = 0
			msg[off+ikev2.PayloadHeaderLen+1] = byte(ikev2.DH_MODP_3072)
			break
		}
		off += ikev2.PayloadHeaderLen + len(p.Data)
	}
	_ = pub
	_ = nonce

	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.6"), Port: 500}
	resp, err := h.Handle(msg, src)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected INVALID_KE_PAYLOAD notify response, got nil")
	}
	respHdr, _ := ikev2.ParseHeader(resp)
	respPls, err := ikev2.ParsePayloads(resp[ikev2.HeaderLen:], respHdr.NextPayload)
	if err != nil {
		t.Fatalf("ParsePayloads response: %v", err)
	}
	notP := ikev2.Find(respPls, ikev2.PayloadNotify)
	if notP == nil {
		t.Fatalf("response missing Notify payload")
	}
	n, err := ikev2.ParseNotify(notP.Data)
	if err != nil {
		t.Fatalf("ParseNotify: %v", err)
	}
	if n.Type != ikev2.NotifyInvalidKEPayload {
		t.Errorf("notify type = %d, want INVALID_KE_PAYLOAD (%d) per RFC 7296 §3.4",
			n.Type, ikev2.NotifyInvalidKEPayload)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
