// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

import (
	"crypto/rand"
	"net"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ipool"
)

// buildUEInitiatorAUTH computes the UE-side AUTH per RFC 7296 §2.15
// (mirror of handler.computeResponderAUTH but with InitiatorSigned
// Octets) — used by tests to drive the IKE_AUTH-final path through
// the verifier.
func buildUEInitiatorAUTH(t *testing.T, u *ctx.UEContext, idiBody []byte) []byte {
	t.Helper()
	prf, err := ikev2.NewPRF(u.PRFID)
	if err != nil {
		t.Fatal(err)
	}
	macedIDForI := prf.PRF(u.Keys.SK_pi, idiBody)
	signed := append([]byte(nil), u.IKEInitRequest...)
	signed = append(signed, u.IKENonceR...)
	signed = append(signed, macedIDForI...)
	padKey := prf.PRF(u.Knh, []byte("Key Pad for IKEv2"))
	return prf.PRF(padKey, signed)
}

// TestHandle_IKEAuthFinal_BuildsSuccessResponse drives the handler
// through the post-EAP-Success IKE_AUTH and verifies the response
// shape per RFC 7296 §1.2 + TS 24.502 §7.3.2.2: AUTH | SA | TSi |
// TSr | CP(CFG_REPLY w/ INTERNAL_IP4_ADDRESS).
func TestHandle_IKEAuthFinal_BuildsSuccessResponse(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	pool, err := ipool.New("10.99.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	h.SetInnerIPPool(pool)

	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.50"), Port: 4500}
	u, ueEnc, ueDec := runIKESAInit(t, h, src)

	// Force the UE into the post-EAP-Success state and stash a
	// synthetic Knh — what the AMF would have delivered via ICS.
	u.State = ctx.StateEAPSuccess
	u.Knh = make([]byte, 32)
	rand.Read(u.Knh)
	// Seed an IDi body — normally cached by handleIKEAuth on the
	// initial IKE_AUTH; we bypass that path here so set directly.
	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0xC0, 0xFF, 0xEE}}
	u.IDiBody = idi.Marshal()

	// Build the UE's IKE_AUTH-final with a §2.15-correct AUTH.
	authIn := &ikev2.Auth{
		Method: ikev2.AuthSharedKeyMIC,
		Data:   buildUEInitiatorAUTH(t, u, u.IDiBody),
	}
	peerSPI := [4]byte{0x77, 0x88, 0x99, 0xAA}
	saIn := &ikev2.SA{Proposals: []ikev2.Proposal{fakeESPProposal(peerSPI)}}

	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadAUTH, Data: authIn.Marshal()},
		{Type: ikev2.PayloadSA, Data: saIn.Marshal()},
		{Type: ikev2.PayloadTSi, Data: fakeTSPayload()},
		{Type: ikev2.PayloadTSr, Data: fakeTSPayload()},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator, MessageID: 5,
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	if err != nil {
		t.Fatalf("UE encrypt IKE_AUTH-final: %v", err)
	}

	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("handler IKE_AUTH-final: %v", err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	respHdr, _, innerResp, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("UE decrypt: %v", err)
	}
	if !respHdr.IsResponse() || respHdr.ExchangeType != ikev2.ExchangeIKEAuth {
		t.Errorf("bad header flags / exchange type")
	}

	// Verify all expected payloads are present.
	if ikev2.Find(innerResp, ikev2.PayloadIDr) == nil {
		t.Errorf("response missing IDr (TS 24.502 §7.3.2.1)")
	}
	authP := ikev2.Find(innerResp, ikev2.PayloadAUTH)
	if authP == nil {
		t.Fatalf("response missing AUTH (RFC 7296 §1.2)")
	}
	authResp, err := ikev2.ParseAuth(authP.Data)
	if err != nil {
		t.Fatalf("ParseAuth: %v", err)
	}
	if authResp.Method != ikev2.AuthSharedKeyMIC {
		t.Errorf("AUTH method = %d, want %d (Shared Key MIC, RFC 7296 §3.8)",
			authResp.Method, ikev2.AuthSharedKeyMIC)
	}
	if len(authResp.Data) != 32 {
		t.Errorf("AUTH data length = %d, want 32 (PRF-HMAC-SHA256 output, RFC 4868)",
			len(authResp.Data))
	}

	saP := ikev2.Find(innerResp, ikev2.PayloadSA)
	if saP == nil {
		t.Fatalf("response missing SA")
	}
	saResp, err := ikev2.ParseSA(saP.Data)
	if err != nil {
		t.Fatalf("ParseSA: %v", err)
	}
	if len(saResp.Proposals) != 1 || saResp.Proposals[0].ProtocolID != ikev2.ProtocolESP {
		t.Errorf("response SA not single-ESP-proposal: got %+v", saResp)
	}
	if len(saResp.Proposals[0].SPI) != 4 {
		t.Fatalf("response ESP SPI len = %d, want 4 (RFC 4303 §2)",
			len(saResp.Proposals[0].SPI))
	}

	if ikev2.Find(innerResp, ikev2.PayloadTSi) == nil ||
		ikev2.Find(innerResp, ikev2.PayloadTSr) == nil {
		t.Errorf("response missing TSi/TSr")
	}

	cpP := ikev2.Find(innerResp, ikev2.PayloadCP)
	if cpP == nil {
		t.Fatalf("response missing CP — pool was wired (TS 24.502 §7.3.2.2)")
	}
	cp, err := ikev2.ParseCP(cpP.Data)
	if err != nil {
		t.Fatalf("ParseCP: %v", err)
	}
	if cp.Type != ikev2.CFGReply {
		t.Errorf("CP Type = %d, want CFG_REPLY (%d)", cp.Type, ikev2.CFGReply)
	}
	ip4 := cp.FindAttr(ikev2.CPInternalIP4Address)
	if ip4 == nil || len(ip4.Value) != 4 {
		t.Fatalf("CP missing INTERNAL_IP4_ADDRESS")
	}
	got := net.IPv4(ip4.Value[0], ip4.Value[1], ip4.Value[2], ip4.Value[3])
	want := net.IPv4(10, 99, 0, 2) // first usable host (gateway is .1)
	if !got.Equal(want) {
		t.Errorf("inner IP = %s, want %s (first host after gateway)", got, want)
	}

	// Side-effects on UE context.
	if u.State != ctx.StateRegistered {
		t.Errorf("state = %s, want %s after IKE_AUTH success (TS 24.502 §7.3.2.2)",
			u.State, ctx.StateRegistered)
	}
	if u.InnerIP != got.String() {
		t.Errorf("UE.InnerIP = %q, want %q", u.InnerIP, got)
	}
	if len(u.ChildSAs) != 1 || !u.ChildSAs[0].Signalling {
		t.Errorf("expected one signalling ChildSA, got %+v", u.ChildSAs)
	}
}

func TestHandle_IKEAuthFinal_NoKnh_RejectsAuthFailed(t *testing.T) {
	// Knh missing → verifier can't run → handler must reject with
	// AUTHENTICATION_FAILED rather than emit a bogus AUTH (RFC 7296
	// §2.16 + §3.10.1).
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.51"), Port: 4500}
	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	u.State = ctx.StateEAPSuccess
	// u.Knh deliberately left nil.

	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadAUTH, Data: (&ikev2.Auth{Method: ikev2.AuthSharedKeyMIC, Data: []byte{1, 2}}).Marshal()},
		{Type: ikev2.PayloadSA, Data: (&ikev2.SA{Proposals: []ikev2.Proposal{fakeESPProposal([4]byte{1, 2, 3, 4})}}).Marshal()},
		{Type: ikev2.PayloadTSi, Data: fakeTSPayload()},
		{Type: ikev2.PayloadTSr, Data: fakeTSPayload()},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator, MessageID: 5,
	}
	req, _ := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("Handle returned go-error: %v", err)
	}
	_, _, innerResp, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("UE decrypt: %v", err)
	}
	notP := ikev2.Find(innerResp, ikev2.PayloadNotify)
	if notP == nil {
		t.Fatal("expected Notify(AUTHENTICATION_FAILED), got none")
	}
	n, _ := ikev2.ParseNotify(notP.Data)
	if n.Type != ikev2.NotifyAuthenticationFailed {
		t.Errorf("Notify = %d, want AUTHENTICATION_FAILED (%d)", n.Type, ikev2.NotifyAuthenticationFailed)
	}
}

func TestHandle_IKEAuthFinal_BadAUTH_RejectsAuthFailed(t *testing.T) {
	// Knh present + AUTH bytes don't match expected → reject.
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.52"), Port: 4500}
	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	u.State = ctx.StateEAPSuccess
	u.Knh = make([]byte, 32)
	rand.Read(u.Knh)
	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0xAA}}
	u.IDiBody = idi.Marshal()

	// Random AUTH bytes — won't match.
	bogus := make([]byte, 32)
	rand.Read(bogus)
	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadAUTH, Data: (&ikev2.Auth{Method: ikev2.AuthSharedKeyMIC, Data: bogus}).Marshal()},
		{Type: ikev2.PayloadSA, Data: (&ikev2.SA{Proposals: []ikev2.Proposal{fakeESPProposal([4]byte{1, 2, 3, 4})}}).Marshal()},
		{Type: ikev2.PayloadTSi, Data: fakeTSPayload()},
		{Type: ikev2.PayloadTSr, Data: fakeTSPayload()},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator, MessageID: 5,
	}
	req, _ := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatal(err)
	}
	_, _, innerResp, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatal(err)
	}
	notP := ikev2.Find(innerResp, ikev2.PayloadNotify)
	if notP == nil {
		t.Fatal("expected Notify rejection, got none")
	}
	n, _ := ikev2.ParseNotify(notP.Data)
	if n.Type != ikev2.NotifyAuthenticationFailed {
		t.Errorf("got %d, want AUTHENTICATION_FAILED", n.Type)
	}
	if u.State == ctx.StateRegistered {
		t.Errorf("UE state advanced to Registered despite AUTH mismatch")
	}
	if len(u.ChildSAs) != 0 {
		t.Errorf("UE has %d ChildSAs after rejected AUTH — should be 0", len(u.ChildSAs))
	}
}
