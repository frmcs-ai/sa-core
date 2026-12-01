// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nausf_ueauthentication"
	mmtcrypto "github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/eapaka"
)

// eapAV is a deterministic EAP-AKA' transformed AV (RFC 9048 Case-3
// style artificial values — CK'/IK' come from DeriveCKPrimeIKPrime).
func eapAV(t *testing.T, snName, identity string) client.AV {
	t.Helper()
	ck := bytes.Repeat([]byte{0xC0}, 16)
	ik := bytes.Repeat([]byte{0xB0}, 16)
	autn := bytes.Repeat([]byte{0xA0}, 16)
	xres := bytes.Repeat([]byte{0xD0}, 8)
	ckp, ikp, err := mmtcrypto.DeriveCKPrimeIKPrime(ck, ik, snName, autn[:6])
	if err != nil {
		t.Fatalf("DeriveCKPrimeIKPrime: %v", err)
	}
	return client.AV{
		AvType:  "EAP_AKA_PRIME",
		RAND:    bytes.Repeat([]byte{0xE0}, 16),
		AUTN:    autn,
		CKPrime: ckp,
		IKPrime: ikp,
		XRES:    xres,
		Supi:    identity,
	}
}

// TestEAPAKAPrime_FullExchange runs the EAP-AKA' challenge/response
// end-to-end: POST returns EAP-Request/AKA'-Challenge; the UE side
// derives the same keys, replies with AT_RES + a correct AT_MAC, and
// the confirmation returns AUTHENTICATION_SUCCESS + K_SEAF.
func TestEAPAKAPrime_FullExchange(t *testing.T) {
	const (
		supi   = "imsi-001010000000001"
		snName = "5G:mnc012.mcc345.3gppnetwork.org"
	)
	av := eapAV(t, snName, supi)
	udm := &fakeUDM{av: av}
	st := newFakeState()
	srv := newTestServer(t, udm, st)

	// POST /ue-authentications → EAP-Request/AKA'-Challenge.
	body, _ := json.Marshal(gen.AuthenticationInfo{SupiOrSuci: supi, ServingNetworkName: snName})
	resp, err := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	var ctx gen.UEAuthenticationCtx
	_ = json.NewDecoder(resp.Body).Decode(&ctx)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status %d, want 201", resp.StatusCode)
	}
	if ctx.AuthType != "EAP_AKA_PRIME" || ctx.EapPayload == nil {
		t.Fatalf("expected EAP_AKA_PRIME + eapPayload, got %+v", ctx)
	}
	reqPkt, err := eapaka.Decode(*ctx.EapPayload)
	if err != nil {
		t.Fatalf("decode EAP request: %v", err)
	}
	if reqPkt.Code != eapaka.CodeRequest || reqPkt.Subtype != eapaka.SubtypeChallenge {
		t.Fatalf("EAP request malformed: code=%d subtype=%d", reqPkt.Code, reqPkt.Subtype)
	}

	// --- UE side: derive keys + build EAP-Response/AKA'-Challenge -----
	keys, err := mmtcrypto.DeriveEAPAKAPrimeKeys(av.CKPrime, av.IKPrime, supi)
	if err != nil {
		t.Fatalf("UE DeriveEAPAKAPrimeKeys: %v", err)
	}
	// AT_RES carries the RES bit-length prefix + RES bytes.
	resAttr := append([]byte{0x00, byte(len(av.XRES) * 8)}, av.XRES...)
	rb := eapaka.NewResponse(reqPkt.Identifier, eapaka.SubtypeChallenge).
		AddRES(resAttr).
		AddMACPlaceholder()
	uePkt, ueMacOff := rb.Assemble()
	mac := mmtcrypto.EAPAKAPrimeMAC(keys.KAut, uePkt)
	copy(uePkt[ueMacOff:ueMacOff+16], mac)

	// PUT confirmation carrying the EAP response.
	confBody, _ := json.Marshal(gen.ConfirmationData{EapPayload: &uePkt})
	confReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/ue-authentications/"+supi+"/5g-aka-confirmation",
		bytes.NewReader(confBody))
	confReq.Header.Set("Content-Type", "application/json")
	confResp, err := http.DefaultClient.Do(confReq)
	if err != nil {
		t.Fatalf("confirmation PUT: %v", err)
	}
	var cdr gen.ConfirmationDataResponse
	_ = json.NewDecoder(confResp.Body).Decode(&cdr)
	_ = confResp.Body.Close()
	if confResp.StatusCode != http.StatusOK {
		t.Fatalf("confirmation status %d, want 200", confResp.StatusCode)
	}
	if cdr.AuthResult != gen.AUTHENTICATIONSUCCESS {
		t.Fatalf("authResult=%v, want AUTHENTICATION_SUCCESS", cdr.AuthResult)
	}
	if cdr.Kseaf == nil || len(*cdr.Kseaf) != 32 {
		t.Fatalf("K_SEAF missing/short on success: %+v", cdr.Kseaf)
	}
	if cdr.EapPayload == nil || (*cdr.EapPayload)[0] != eapaka.CodeSuccess {
		t.Fatalf("expected EAP-Success payload, got %+v", cdr.EapPayload)
	}
}

// TestEAPAKAPrime_BadMAC rejects a response whose AT_MAC does not
// verify (wrong K_aut).
func TestEAPAKAPrime_BadMAC(t *testing.T) {
	const (
		supi   = "imsi-001010000000002"
		snName = "5G:mnc012.mcc345.3gppnetwork.org"
	)
	av := eapAV(t, snName, supi)
	udm := &fakeUDM{av: av}
	srv := newTestServer(t, udm, newFakeState())

	body, _ := json.Marshal(gen.AuthenticationInfo{SupiOrSuci: supi, ServingNetworkName: snName})
	resp, _ := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(body))
	var ctx gen.UEAuthenticationCtx
	_ = json.NewDecoder(resp.Body).Decode(&ctx)
	_ = resp.Body.Close()
	reqPkt, _ := eapaka.Decode(*ctx.EapPayload)

	resAttr := append([]byte{0x00, byte(len(av.XRES) * 8)}, av.XRES...)
	rb := eapaka.NewResponse(reqPkt.Identifier, eapaka.SubtypeChallenge).AddRES(resAttr).AddMACPlaceholder()
	uePkt, ueMacOff := rb.Assemble()
	// Corrupt MAC: key with the wrong K_aut.
	badMAC := mmtcrypto.EAPAKAPrimeMAC(bytes.Repeat([]byte{0x00}, 32), uePkt)
	copy(uePkt[ueMacOff:ueMacOff+16], badMAC)

	confBody, _ := json.Marshal(gen.ConfirmationData{EapPayload: &uePkt})
	confReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/ue-authentications/"+supi+"/5g-aka-confirmation",
		bytes.NewReader(confBody))
	confReq.Header.Set("Content-Type", "application/json")
	confResp, _ := http.DefaultClient.Do(confReq)
	var cdr gen.ConfirmationDataResponse
	_ = json.NewDecoder(confResp.Body).Decode(&cdr)
	_ = confResp.Body.Close()
	if cdr.AuthResult != gen.AUTHENTICATIONFAILURE {
		t.Fatalf("bad-MAC authResult=%v, want AUTHENTICATION_FAILURE", cdr.AuthResult)
	}
	if cdr.Kseaf != nil {
		t.Fatal("K_SEAF must not be returned on failure")
	}
}
