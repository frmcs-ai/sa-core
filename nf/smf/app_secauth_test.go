// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/smf"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/dnaaa"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// startSMFSecAuth is startSMF plus the secondary-auth knobs.
func startSMFSecAuth(t *testing.T, dsn, udsfEP, pcfEP, amfEP, upfAddr, dnaaaEP string, dnns []string) (*smf.App, func()) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	app, err := smf.New(smf.Config{
		DefaultQFI:        1,
		DB:                db.Config{DSN: dsn, MaxConns: 4, MinConns: 1, ConnectTimeout: 5 * time.Second, HealthCheckPeriod: 5 * time.Second},
		UDSF:              state.Config{Endpoint: udsfEP, APIVersion: "v1", RequestTimeout: 5 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second},
		UECIDR:            "10.46.0.0/24",
		UPFN4Addr:         upfAddr,
		N4NodeID:          "127.0.0.1",
		PCFEndpoint:       pcfEP,
		AMFCommEndpoint:   amfEP,
		SBIAddr:           "127.0.0.1:0",
		ProbeAddr:         "127.0.0.1:0",
		MetricsAddr:       "127.0.0.1:0",
		NotificationBase:  "http://127.0.0.1:0",
		SecondaryAuthDNNs: dnns,
		DNAAAEndpoint:     dnaaaEP,
	})
	if err != nil {
		t.Fatalf("smf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// postCreateSmContext drives Create SM Context for (supi, psi, dnn).
func postCreateSmContext(t *testing.T, sbiAddr, supi string, psi uint8, dnn string) *http.Response {
	t.Helper()
	n1 := buildEstablishmentRequest(t, psi, 1)
	createJSON, _ := json.Marshal(map[string]any{
		"supi":               supi,
		"pduSessionId":       psi,
		"dnn":                dnn,
		"servingNfId":        "9f7d5a3c-1b2e-4d6f-8a90-123456789abc",
		"servingNetwork":     map[string]any{"mcc": "001", "mnc": "01"},
		"anType":             "3GPP_ACCESS",
		"requestType":        "INITIAL_REQUEST",
		"smContextStatusUri": "http://amf.test/callbacks/sm-context-status/1",
		"n1SmMsg":            map[string]any{"contentId": "n1SmMsg"},
	})
	ct, body, err := sbi.BuildRelated(createJSON, []sbi.BinaryPart{
		{ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: n1},
	})
	if err != nil {
		t.Fatalf("build multipart: %v", err)
	}
	resp, err := http.Post("http://"+sbiAddr+"/nsmf-pdusession/v1/sm-contexts", ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST sm-contexts: %v", err)
	}
	return resp
}

// postAuthComplete answers a PDU SESSION AUTHENTICATION COMMAND: the
// fake UE's upper layers run EAP MD5-Challenge (RFC 3748 §5.4) with
// the given secret and the answer rides a PDU SESSION AUTHENTICATION
// COMPLETE through Update SM Context — the AMF-forwarded uplink N1
// path (TS 33.501 §11.1.1).
func postAuthComplete(t *testing.T, sbiAddr, ref, secret string, psi uint8, cmdN1 []byte) *http.Response {
	t.Helper()
	if cmdN1[3] != nas.MessageTypePDUSessionAuthenticationCommand {
		t.Fatalf("N1 type = %#x, want AUTHENTICATION COMMAND (197)", cmdN1[3])
	}
	var cmd nas.PDUSessionAuthenticationCommand
	if err := cmd.Decode(cmdN1[4:]); err != nil {
		t.Fatalf("decode command: %v", err)
	}
	pkt, err := dnaaa.Decode(cmd.EAPMessage.Value)
	if err != nil || pkt.Code != dnaaa.CodeRequest || pkt.Type != dnaaa.TypeMD5Challenge {
		t.Fatalf("EAP IE is not an MD5-Challenge request: %v %+v", err, pkt)
	}
	challenge, _, err := dnaaa.ParseMD5TypeData(pkt.TypeData)
	if err != nil {
		t.Fatalf("parse challenge: %v", err)
	}
	eapResp := dnaaa.MD5ChallengeResponse(pkt.Identifier, secret, challenge, "ue")

	raw, err := (&nas.PDUSessionAuthenticationComplete{
		PDUSessionID: psi,
		PTI:          0,
		EAPMessage:   nas.EAPMessage{Value: eapResp},
	}).Encode()
	if err != nil {
		t.Fatalf("encode complete: %v", err)
	}
	updJSON, _ := json.Marshal(map[string]any{
		"n1SmMsg": map[string]any{"contentId": "n1Msg"},
	})
	ct, body, err := sbi.BuildRelated(updJSON, []sbi.BinaryPart{
		{ContentID: "n1Msg", ContentType: sbi.ContentType5GNAS, Body: raw},
	})
	if err != nil {
		t.Fatalf("build multipart: %v", err)
	}
	resp, err := http.Post("http://"+sbiAddr+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/modify", ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST modify: %v", err)
	}
	return resp
}

// TestSMF_SecondaryAuth_EAP_EndToEnd drives the full TS 23.502
// §4.3.2.3 / TS 33.501 §11.1.2 secondary authentication at the app
// level against a real PCF / UDSF / Postgres, the emulated UPF + AMF
// and the reference DN-AAA (EAP MD5-Challenge):
//
//  1. Create for a secured DNN → 201, and the first downlink N1 is
//     the PDU SESSION AUTHENTICATION COMMAND (not the accept), no N2.
//  2. Fake UE answers the MD5-Challenge → ESTABLISHMENT ACCEPT with
//     the EAP-success in the EAP message IE + the N2 setup transfer.
//  3. A UE with the wrong secret → ESTABLISHMENT REJECT, 5GSM cause
//     #29 + EAP-failure; the SM context is gone (release → 404).
//  4. A non-secured DNN on the same SMF goes straight to the accept
//     with no EAP message IE — the legacy path untouched.
func TestSMF_SecondaryAuth_EAP_EndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()

	udsfApp, err := udsf.NewWithValkey(valkeyEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.NewWithValkey: %v", err)
	}
	udsfCtx, cancelUDSF := context.WithCancel(context.Background())
	udsfDone := make(chan error, 1)
	go func() { udsfDone <- udsfApp.Run(udsfCtx) }()
	defer func() { cancelUDSF(); <-udsfDone }()
	waitReady(t, udsfApp.ProbeAddr())
	udsfEP := "http://" + udsfApp.SBIAddr()

	pcfApp, err := pcf.NewWithDeps(writePolicy(t), udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pcf.NewWithDeps: %v", err)
	}
	pcfCtx, cancelPCF := context.WithCancel(context.Background())
	pcfDone := make(chan error, 1)
	go func() { pcfDone <- pcfApp.Run(pcfCtx) }()
	defer func() { cancelPCF(); <-pcfDone }()
	waitReady(t, pcfApp.ProbeAddr())

	_, upfAddr := startFakeUPF(t)
	amfSrv, n1n2Ch := startFakeAMF(t)

	const goodSUPI = "imsi-001010000000021"
	const badSUPI = "imsi-001010000000022"
	const legacySUPI = "imsi-001010000000023"

	// Reference DN-AAA: goodSUPI holds the right secret; badSUPI is
	// unknown to the DN (challenged, then failed).
	dnSrv := httptest.NewServer(dnaaa.NewServer(dnaaa.ServerConfig{
		Users:             map[string]string{goodSUPI: "s3cret"},
		AuthorizationData: map[string]string{"dnProfile": "gold"},
	}))
	defer dnSrv.Close()

	smfApp, stop := startSMFSecAuth(t, dsn, udsfEP, "http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr,
		dnSrv.URL, []string{"corp"})
	defer stop()

	nextN1N2 := func(what string) n1n2Capture {
		t.Helper()
		select {
		case c := <-n1n2Ch:
			return c
		case <-time.After(15 * time.Second):
			t.Fatalf("no N1N2MessageTransfer within 15s (%s)", what)
			return n1n2Capture{}
		}
	}

	// --- 1+2. success: COMMAND → COMPLETE → ACCEPT w/ EAP-success ------
	const psi = 5
	resp := postCreateSmContext(t, smfApp.SBIAddr(), goodSUPI, psi, "corp")
	if resp.StatusCode != http.StatusCreated {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(resp.Body)
		t.Fatalf("create (secured): status %d, want 201 (body: %s)", resp.StatusCode, raw.String())
	}
	_ = resp.Body.Close()

	cap := nextN1N2("authentication command")
	if len(cap.N1) < 4 || cap.N1[3] != nas.MessageTypePDUSessionAuthenticationCommand {
		t.Fatalf("first downlink N1 type = %#x, want AUTHENTICATION COMMAND — the accept must wait for the DN", cap.N1[3])
	}
	if len(cap.N2) != 0 {
		t.Fatalf("AUTHENTICATION COMMAND rode with %d bytes of N2 — none exists during EAP", len(cap.N2))
	}

	ref := goodSUPI + "-5"
	cResp := postAuthComplete(t, smfApp.SBIAddr(), ref, "s3cret", psi, cap.N1)
	if cResp.StatusCode != http.StatusOK {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(cResp.Body)
		t.Fatalf("authentication complete: status %d, want 200 (body: %s)", cResp.StatusCode, raw.String())
	}
	_ = cResp.Body.Close()

	cap = nextN1N2("establishment accept")
	if cap.N1[3] != nas.MessageTypePDUSessionEstablishmentAccept {
		t.Fatalf("post-EAP N1 type = %#x, want ESTABLISHMENT ACCEPT", cap.N1[3])
	}
	var accept nas.PDUSessionEstablishmentAccept
	if err := accept.Decode(cap.N1[4:]); err != nil {
		t.Fatalf("decode accept: %v", err)
	}
	if accept.EAPMessage == nil {
		t.Fatal("accept missing the EAP message IE (TS 24.501 §6.3.1.1: EAP-success rides the accept)")
	}
	if pkt, err := dnaaa.Decode(accept.EAPMessage.Value); err != nil || pkt.Code != dnaaa.CodeSuccess {
		t.Fatalf("accept EAP IE = %x, want an EAP-Success packet", accept.EAPMessage.Value)
	}
	if len(cap.N2) == 0 {
		t.Fatal("accept without the N2 setup request transfer")
	}

	// --- 3. failure: wrong secret → REJECT #29 + EAP-failure -----------
	resp = postCreateSmContext(t, smfApp.SBIAddr(), badSUPI, psi, "corp")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create (bad UE): status %d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()
	cap = nextN1N2("authentication command (bad UE)")
	if cap.N1[3] != nas.MessageTypePDUSessionAuthenticationCommand {
		t.Fatalf("bad-UE first N1 type = %#x, want AUTHENTICATION COMMAND", cap.N1[3])
	}
	badRef := badSUPI + "-5"
	cResp = postAuthComplete(t, smfApp.SBIAddr(), badRef, "wrong-secret", psi, cap.N1)
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("authentication complete (bad UE): status %d, want 200", cResp.StatusCode)
	}
	_ = cResp.Body.Close()

	cap = nextN1N2("establishment reject")
	if cap.N1[3] != nas.MessageTypePDUSessionEstablishmentReject {
		t.Fatalf("bad-UE final N1 type = %#x, want ESTABLISHMENT REJECT", cap.N1[3])
	}
	var reject nas.PDUSessionEstablishmentReject
	if err := reject.Decode(cap.N1[4:]); err != nil {
		t.Fatalf("decode reject: %v", err)
	}
	if reject.Cause5GSM.Value != 29 {
		t.Fatalf("reject 5GSM cause = #%d, want #29 user authentication or authorization failed", reject.Cause5GSM.Value)
	}
	if reject.EAPMessage == nil {
		t.Fatal("reject missing the EAP-failure IE (TS 24.501 §6.3.1.1 b)")
	}
	if pkt, err := dnaaa.Decode(reject.EAPMessage.Value); err != nil || pkt.Code != dnaaa.CodeFailure {
		t.Fatalf("reject EAP IE = %x, want an EAP-Failure packet", reject.EAPMessage.Value)
	}
	// The rejected session's context is gone.
	relResp, err := http.Post("http://"+smfApp.SBIAddr()+"/nsmf-pdusession/v1/sm-contexts/"+badRef+"/release", "application/json", nil)
	if err != nil {
		t.Fatalf("POST release: %v", err)
	}
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusNotFound {
		t.Fatalf("release after reject: status %d, want 404 (context must be gone)", relResp.StatusCode)
	}

	// --- 4. legacy DNN on the same SMF: straight accept, no EAP IE ------
	resp = postCreateSmContext(t, smfApp.SBIAddr(), legacySUPI, psi, "internet")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create (legacy): status %d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()
	cap = nextN1N2("legacy accept")
	if cap.N1[3] != nas.MessageTypePDUSessionEstablishmentAccept {
		t.Fatalf("legacy first N1 type = %#x, want ESTABLISHMENT ACCEPT", cap.N1[3])
	}
	var legacyAccept nas.PDUSessionEstablishmentAccept
	if err := legacyAccept.Decode(cap.N1[4:]); err != nil {
		t.Fatalf("decode legacy accept: %v", err)
	}
	if legacyAccept.EAPMessage != nil {
		t.Fatal("legacy accept grew an EAP message IE — config off must be a zero-change path")
	}
}
