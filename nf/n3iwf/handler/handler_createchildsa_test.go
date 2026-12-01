// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/userplane"
)

// fakeESPProposal builds an ESP proposal with the supplied 4-octet
// initiator SPI matching what the handler will accept (AES-CBC-256 +
// HMAC-SHA-256-128 + ESN_NONE) per RFC 7296 §1.3 / RFC 4303 §2.
func fakeESPProposal(spi [4]byte) ikev2.Proposal {
	return ikev2.Proposal{
		Num:        1,
		ProtocolID: ikev2.ProtocolESP,
		SPI:        spi[:],
		Transforms: []ikev2.Transform{
			{
				Type: ikev2.TransformENCR, ID: ikev2.ENCR_AES_CBC,
				Attributes: []ikev2.Attribute{
					{Type: ikev2.AttrKeyLength, IsTV: true, TVValue: 256},
				},
			},
			{Type: ikev2.TransformINTEG, ID: ikev2.INTEG_HMAC_SHA256_128},
			{Type: ikev2.TransformESN, ID: ikev2.ESN_NONE},
		},
	}
}

// fakeTSPayload builds a minimal §3.13 Traffic Selector payload body
// — one IPv4 selector covering 0.0.0.0/0, all ports / protocols.
// We don't parse it in tests; the handler echoes Data verbatim so a
// fixed byte slice is fine.
func fakeTSPayload() []byte {
	// §3.13.1 Traffic Selector substructure: TS Type (1) | IP Protocol
	// (1) | Selector Length (2) | Start Port (2) | End Port (2) |
	// Starting Address (variable) | Ending Address (variable)
	//   TS_IPV4_ADDR_RANGE = 7
	//   IP Protocol 0 = ANY
	//   Selector Length = 16 (header 8 + 4 + 4)
	//   Ports 0..0xFFFF
	//   0.0.0.0 .. 255.255.255.255
	ts := []byte{
		0x07, 0x00, 0x00, 0x10,
		0x00, 0x00, 0xFF, 0xFF,
		0x00, 0x00, 0x00, 0x00,
		0xFF, 0xFF, 0xFF, 0xFF,
	}
	// TS payload body header per §3.13: Number of TSs (1) | RESERVED (3) | TSs.
	body := []byte{1, 0, 0, 0}
	body = append(body, ts...)
	return body
}

func TestHandle_CreateChildSA_HappyPath(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	// Force the UE state to Registered so the handler treats the
	// child SA as a signalling SA per TS 24.502 §7.4 (the EAP-5G
	// happy path lives in another test).
	u.State = ctx.StateRegistered

	// Build CREATE_CHILD_SA request: SA(ESP) | Ni | TSi | TSr.
	// Using a deterministic peer SPI so we can assert the response
	// echoes it as SPIOut.
	peerSPI := [4]byte{0xDE, 0xAD, 0xBE, 0xEF}
	prop := fakeESPProposal(peerSPI)
	saIn := &ikev2.SA{Proposals: []ikev2.Proposal{prop}}
	ni := make([]byte, 32)
	rand.Read(ni)
	tsi := fakeTSPayload()
	tsr := fakeTSPayload()

	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadSA, Data: saIn.Marshal()},
		{Type: ikev2.PayloadNonce, Data: ni},
		{Type: ikev2.PayloadTSi, Data: tsi},
		{Type: ikev2.PayloadTSr, Data: tsr},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeCreateChildSA,
		Flags:        ikev2.FlagInitiator,
		MessageID:    7, // arbitrary post-IKE_AUTH
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	if err != nil {
		t.Fatalf("UE encrypt CREATE_CHILD_SA: %v", err)
	}

	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("handler CREATE_CHILD_SA: %v", err)
	}
	if resp == nil {
		t.Fatalf("nil response")
	}

	respHdr, _, innerResp, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("UE decrypt response: %v", err)
	}
	if !respHdr.IsResponse() {
		t.Errorf("Response flag not set on CREATE_CHILD_SA response (RFC 7296 §3.1)")
	}
	if respHdr.ExchangeType != ikev2.ExchangeCreateChildSA {
		t.Errorf("ExchangeType = %d, want %d", respHdr.ExchangeType, ikev2.ExchangeCreateChildSA)
	}
	if respHdr.MessageID != 7 {
		t.Errorf("MessageID = %d, want 7 (echo of request)", respHdr.MessageID)
	}

	// Validate response payloads: SA + Nr + TSi + TSr.
	saP := ikev2.Find(innerResp, ikev2.PayloadSA)
	nrP := ikev2.Find(innerResp, ikev2.PayloadNonce)
	tsiR := ikev2.Find(innerResp, ikev2.PayloadTSi)
	tsrR := ikev2.Find(innerResp, ikev2.PayloadTSr)
	if saP == nil || nrP == nil || tsiR == nil || tsrR == nil {
		t.Fatalf("response missing SA/Nonce/TSi/TSr")
	}
	saResp, err := ikev2.ParseSA(saP.Data)
	if err != nil {
		t.Fatalf("response SA decode: %v", err)
	}
	if len(saResp.Proposals) != 1 {
		t.Fatalf("response SA has %d proposals, want 1", len(saResp.Proposals))
	}
	if saResp.Proposals[0].ProtocolID != ikev2.ProtocolESP {
		t.Errorf("ProtocolID = %d, want ESP (3)", saResp.Proposals[0].ProtocolID)
	}
	if len(saResp.Proposals[0].SPI) != 4 {
		t.Fatalf("response ESP SPI length = %d, want 4 (RFC 4303 §2)",
			len(saResp.Proposals[0].SPI))
	}
	respSPI := binary.BigEndian.Uint32(saResp.Proposals[0].SPI)
	if respSPI <= 255 {
		t.Errorf("response ESP SPI = %d, must be > 255 (RFC 7296 §2.6 reserved)", respSPI)
	}

	// UE-side §2.17 KEYMAT derivation must match what the handler stashed.
	prf, _ := ikev2.NewPRF(u.PRFID)
	nrBytes, _ := ikev2.ParseNonce(nrP.Data)
	ueChild, err := prf.DeriveChildSAKeys(u.Keys.SK_d, ni, []byte(nrBytes), nil, 32, 32)
	if err != nil {
		t.Fatalf("UE DeriveChildSAKeys: %v", err)
	}

	if len(u.ChildSAs) != 1 {
		t.Fatalf("UEContext has %d child SAs, want 1", len(u.ChildSAs))
	}
	csa := u.ChildSAs[0]
	if csa.SPIIn != respSPI {
		t.Errorf("ChildSA.SPIIn = %x, response had %x", csa.SPIIn, respSPI)
	}
	if csa.SPIOut != binary.BigEndian.Uint32(peerSPI[:]) {
		t.Errorf("ChildSA.SPIOut = %x, want %x (peer's offered SPI)",
			csa.SPIOut, peerSPI)
	}
	if !bytesEqual(csa.EncrKeyIn, ueChild.SK_ei) {
		t.Errorf("SK_ei mismatch (UE vs N3IWF) — §2.17 KEYMAT inconsistent")
	}
	if !bytesEqual(csa.IntegKeyIn, ueChild.SK_ai) {
		t.Errorf("SK_ai mismatch")
	}
	if !bytesEqual(csa.EncrKeyOut, ueChild.SK_er) {
		t.Errorf("SK_er mismatch")
	}
	if !bytesEqual(csa.IntegKeyOut, ueChild.SK_ar) {
		t.Errorf("SK_ar mismatch")
	}
	if !csa.Signalling {
		t.Errorf("first child SA should be flagged as signalling (TS 24.502 §7.4)")
	}
	if u.State != ctx.StatePDUActive {
		t.Errorf("state = %s, want PDU_ACTIVE after first child SA", u.State)
	}
}

func TestHandle_CreateChildSA_UserPlane_AllocatesTEID(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.20"), Port: 500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	u.State = ctx.StateRegistered

	// Pre-seed a signalling ChildSA so the next CREATE_CHILD_SA is
	// treated as user-plane per the package convention (TS 24.502
	// §7.4: "the first IPsec SA established between the UE and
	// the N3IWF is the signalling SA").
	u.ChildSAs = append(u.ChildSAs, ctx.ChildSA{Signalling: true})

	// Drive a CREATE_CHILD_SA with a fresh peer SPI.
	peerSPI := [4]byte{0x12, 0x34, 0x56, 0x78}
	prop := fakeESPProposal(peerSPI)
	saIn := &ikev2.SA{Proposals: []ikev2.Proposal{prop}}
	ni := make([]byte, 32)
	rand.Read(ni)

	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadSA, Data: saIn.Marshal()},
		{Type: ikev2.PayloadNonce, Data: ni},
		{Type: ikev2.PayloadTSi, Data: fakeTSPayload()},
		{Type: ikev2.PayloadTSr, Data: fakeTSPayload()},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeCreateChildSA,
		Flags:        ikev2.FlagInitiator, MessageID: 11,
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("handler CREATE_CHILD_SA: %v", err)
	}
	if _, _, _, err := ueDec.DecryptMessage(resp); err != nil {
		t.Fatalf("UE decrypt: %v", err)
	}

	if len(u.ChildSAs) != 2 {
		t.Fatalf("want 2 child SAs (signalling + UP), have %d", len(u.ChildSAs))
	}
	upSA := u.ChildSAs[1]
	if upSA.Signalling {
		t.Errorf("second SA should not be flagged signalling")
	}
	if upSA.TEIDDown == 0 {
		t.Errorf("user-plane child SA must have non-zero TEIDDown (TS 29.281 §5.1)")
	}
}

func TestHandle_RegisterUPSA_AddsBridgeToRegistry(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	registry := userplane.NewRegistry()
	h.SetRegistry(registry)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.30"), Port: 4500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	u.State = ctx.StateRegistered
	u.ChildSAs = append(u.ChildSAs, ctx.ChildSA{Signalling: true})

	// Drive a user-plane CREATE_CHILD_SA through the handler.
	peerSPI := [4]byte{0xAB, 0xCD, 0xEF, 0x01}
	saIn := &ikev2.SA{Proposals: []ikev2.Proposal{fakeESPProposal(peerSPI)}}
	ni := make([]byte, 32)
	rand.Read(ni)
	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadSA, Data: saIn.Marshal()},
		{Type: ikev2.PayloadNonce, Data: ni},
		{Type: ikev2.PayloadTSi, Data: fakeTSPayload()},
		{Type: ikev2.PayloadTSr, Data: fakeTSPayload()},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeCreateChildSA,
		Flags:        ikev2.FlagInitiator, MessageID: 13,
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Handle(req, src); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	// Drain so we don't stall.
	if resp, _ := h.Handle(req, src); resp != nil {
		ueDec.DecryptMessage(resp)
	}

	// Now simulate N2 PDU Session Resource Setup landing the UPF
	// TEID. childIdx=1 because [0] was the seeded signalling SA.
	upfTEID := uint32(0xCAFE0001)
	upfAddr := &net.UDPAddr{IP: net.ParseIP("192.0.2.50"), Port: 2152}
	if err := h.RegisterUPSA(u.UEID, 1, upfTEID, src, upfAddr); err != nil {
		t.Fatalf("RegisterUPSA: %v", err)
	}

	// Bridge should now be reachable by both keys.
	bridgeBySPI := registry.LookupBySPI(u.ChildSAs[1].SPIIn)
	if bridgeBySPI == nil {
		t.Fatalf("bridge not registered by inbound SPI %08x", u.ChildSAs[1].SPIIn)
	}
	if bridgeBySPI.TEIDUp != upfTEID {
		t.Errorf("bridge TEIDUp = %x, want %x", bridgeBySPI.TEIDUp, upfTEID)
	}
	if bridgeBySPI.UPFAddr != upfAddr {
		t.Errorf("bridge UPFAddr not stored — transport can't forward G-PDUs")
	}
	bridgeByTEID := registry.LookupByTEID(u.ChildSAs[1].TEIDDown)
	if bridgeByTEID != bridgeBySPI {
		t.Errorf("LookupByTEID returned different bridge than LookupBySPI — index inconsistent")
	}
}

func TestHandle_RegisterUPSA_RejectsSignallingSA(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	registry := userplane.NewRegistry()
	h.SetRegistry(registry)
	u := mgr.Create("203.0.113.31", 4500)
	u.ChildSAs = append(u.ChildSAs, ctx.ChildSA{Signalling: true})
	err := h.RegisterUPSA(u.UEID, 0, 1, nil, nil)
	if err == nil {
		t.Fatal("RegisterUPSA accepted a signalling-flagged child SA")
	}
}

func TestHandle_RegisterUPSA_RequiresRegistry(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local") // no SetRegistry
	u := mgr.Create("203.0.113.32", 4500)
	u.ChildSAs = append(u.ChildSAs, ctx.ChildSA{TEIDDown: 1})
	if err := h.RegisterUPSA(u.UEID, 0, 1, nil, nil); err == nil {
		t.Fatal("RegisterUPSA accepted call without registry wired")
	}
}

func TestHandle_CreateChildSA_NoAcceptableProposal_RejectedWithNoProposalChosen(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.11"), Port: 500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	u.State = ctx.StateRegistered

	// Propose AES-CBC-128 (KeyLength=128) — handler requires 256.
	bad := ikev2.Proposal{
		Num:        1,
		ProtocolID: ikev2.ProtocolESP,
		SPI:        []byte{1, 2, 3, 4},
		Transforms: []ikev2.Transform{
			{
				Type: ikev2.TransformENCR, ID: ikev2.ENCR_AES_CBC,
				Attributes: []ikev2.Attribute{
					{Type: ikev2.AttrKeyLength, IsTV: true, TVValue: 128},
				},
			},
			{Type: ikev2.TransformINTEG, ID: ikev2.INTEG_HMAC_SHA256_128},
			{Type: ikev2.TransformESN, ID: ikev2.ESN_NONE},
		},
	}
	saIn := &ikev2.SA{Proposals: []ikev2.Proposal{bad}}
	ni := make([]byte, 32)
	rand.Read(ni)

	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadSA, Data: saIn.Marshal()},
		{Type: ikev2.PayloadNonce, Data: ni},
		{Type: ikev2.PayloadTSi, Data: fakeTSPayload()},
		{Type: ikev2.PayloadTSr, Data: fakeTSPayload()},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeCreateChildSA,
		Flags:        ikev2.FlagInitiator, MessageID: 8,
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_, _, innerResp, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("UE decrypt: %v", err)
	}
	notP := ikev2.Find(innerResp, ikev2.PayloadNotify)
	if notP == nil {
		t.Fatalf("expected Notify in response")
	}
	n, _ := ikev2.ParseNotify(notP.Data)
	if n.Type != ikev2.NotifyNoProposalChosen {
		t.Errorf("notify = %d, want NO_PROPOSAL_CHOSEN (%d)",
			n.Type, ikev2.NotifyNoProposalChosen)
	}
	if len(u.ChildSAs) != 0 {
		t.Errorf("rejected request must not stash a child SA, have %d", len(u.ChildSAs))
	}
}

func TestHandle_CreateChildSA_MissingMandatoryPayload_RejectedWithInvalidSyntax(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.12"), Port: 500}

	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	u.State = ctx.StateRegistered

	// Send only SA + Ni — missing TSi/TSr.
	prop := fakeESPProposal([4]byte{0xCA, 0xFE, 0xBA, 0xBE})
	saIn := &ikev2.SA{Proposals: []ikev2.Proposal{prop}}
	ni := make([]byte, 32)
	rand.Read(ni)

	innerReq := []ikev2.Payload{
		{Type: ikev2.PayloadSA, Data: saIn.Marshal()},
		{Type: ikev2.PayloadNonce, Data: ni},
	}
	reqHdr := ikev2.Header{
		SPIi: u.IKEInitiator, SPIr: u.IKEResponder,
		ExchangeType: ikev2.ExchangeCreateChildSA,
		Flags:        ikev2.FlagInitiator, MessageID: 9,
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil, innerReq)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_, _, innerResp, err := ueDec.DecryptMessage(resp)
	if err != nil {
		t.Fatalf("UE decrypt: %v", err)
	}
	notP := ikev2.Find(innerResp, ikev2.PayloadNotify)
	if notP == nil {
		t.Fatal("expected Notify")
	}
	n, _ := ikev2.ParseNotify(notP.Data)
	if n.Type != ikev2.NotifyInvalidSyntax {
		t.Errorf("notify = %d, want INVALID_SYNTAX (%d)", n.Type, ikev2.NotifyInvalidSyntax)
	}
}
