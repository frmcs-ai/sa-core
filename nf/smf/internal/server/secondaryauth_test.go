// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Handler-level tests for DN-AAA secondary authentication
// (TS 23.502 §4.3.2.3, TS 33.501 §11.1, TS 24.501 §6.3.1): the EAP
// loop over PDU SESSION AUTHENTICATION COMMAND / COMPLETE, T3590
// supervision, the success/failure endings, pod-restart resume, the
// SMF's pass-through opacity and the legacy byte pin.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/dnaaa"
)

// --- fakes -------------------------------------------------------------------

// syncAMF is a mutex-guarded N1N2 capture — PostSmContexts pushes N1
// from a goroutine, so the plain fakeAMF would race.
type syncAMF struct {
	mu  sync.Mutex
	n1s [][]byte
	n2s [][]byte
}

func (f *syncAMF) TransferN1N2(_ context.Context, _ string, _ int, n1, n2 []byte, _ namf.NgapIeType, _ *common.Snssai) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n1s = append(f.n1s, append([]byte(nil), n1...))
	f.n2s = append(f.n2s, append([]byte(nil), n2...))
	return nil
}

// waitN1 blocks until n N1 transfers arrived (the async pushes).
func (f *syncAMF) waitN1(t *testing.T, n int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		if len(f.n1s) >= n {
			out := make([][]byte, len(f.n1s))
			copy(out, f.n1s)
			f.mu.Unlock()
			return out
		}
		f.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d N1 transfers", n)
	return nil
}

func (f *syncAMF) lastN2(t *testing.T) []byte {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.n2s) == 0 {
		t.Fatal("no N2 captured")
	}
	return f.n2s[len(f.n2s)-1]
}

// fakeDNAAA is a scripted DNAAAClient recording what the SMF relays.
type fakeDNAAA struct {
	mu        sync.Mutex
	start     dnaaa.Exchange
	startErr  error
	script    []dnaaa.Exchange // successive Continue answers
	relayed   [][]byte         // EAP bytes the SMF passed to Continue
	sessionID []string
}

func (f *fakeDNAAA) Start(context.Context, string, string, string, string) (dnaaa.Exchange, error) {
	return f.start, f.startErr
}

func (f *fakeDNAAA) Continue(_ context.Context, sid string, eap []byte) (dnaaa.Exchange, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.relayed = append(f.relayed, append([]byte(nil), eap...))
	f.sessionID = append(f.sessionID, sid)
	if len(f.script) == 0 {
		return dnaaa.Exchange{}, fmt.Errorf("fakeDNAAA: script exhausted")
	}
	ex := f.script[0]
	f.script = f.script[1:]
	return ex, nil
}

// --- harness -----------------------------------------------------------------

const securedDNN = "corp"

// eapReq1 is an opaque EAP-Request stand-in: the SMF must treat it
// as bytes (the method type 0xEE is deliberately garbage — only the
// UE's upper layers and the DN-AAA interpret it, TS 33.501 §11.1.1).
var eapReq1 = []byte{dnaaa.CodeRequest, 1, 0, 9, 0xEE, 0xDE, 0xAD, 0xBE, 0xEF}
var eapReq2 = []byte{dnaaa.CodeRequest, 2, 0, 7, 0xEE, 0xCA, 0xFE}

type secRig struct {
	*rig
	amf *syncAMF
	dn  *fakeDNAAA
}

// newSecRig builds a rig whose AMF capture is goroutine-safe and
// whose DN-AAA is the scripted fake, with secondary auth enabled for
// securedDNN.
func newSecRig(t *testing.T, dn *fakeDNAAA) *secRig {
	t.Helper()
	r := newRig(t)
	amf := &syncAMF{}
	r.h = New(Config{DefaultQFI: 1}, r.st, r.ip, r.n4c, r.pcf, amf, nil).
		WithTimers(r.sched).
		WithSecondaryAuth(dn, map[string]bool{securedDNN: true})
	return &secRig{rig: r, amf: amf, dn: dn}
}

// postCreate drives PostSmContexts with a fresh PDU SESSION
// ESTABLISHMENT REQUEST for the given DNN.
func (r *secRig) postCreate(t *testing.T, dnn string) *httptest.ResponseRecorder {
	t.Helper()
	n1, err := (&nas.PDUSessionEstablishmentRequest{
		PDUSessionID: testPSI,
		PTI:          1,
		IntegrityProtectionMaximumDataRate: nas.MaxDataRatePerUEForUserPlaneIntegrity{
			MaxUL: 0xFF, MaxDL: 0xFF,
		},
		PDUSessionType: &nas.PDUSessionType{Value: 1},
	}).Encode()
	if err != nil {
		t.Fatalf("encode establishment request: %v", err)
	}
	createJSON, _ := json.Marshal(map[string]any{
		"supi":               testSUPI,
		"pduSessionId":       testPSI,
		"dnn":                dnn,
		"anType":             "3GPP_ACCESS",
		"servingNetwork":     map[string]any{"mcc": "001", "mnc": "01"},
		"servingNfId":        "9f7d5a3c-1b2e-4d6f-8a90-123456789abc",
		"smContextStatusUri": "http://amf.test/callbacks/sm-context-status/1",
		"n1SmMsg":            map[string]any{"contentId": "n1SmMsg"},
	})
	ct, body, err := sbi.BuildRelated(createJSON, []sbi.BinaryPart{
		{ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: n1},
	})
	if err != nil {
		t.Fatalf("build multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/sm-contexts", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	Router(r.h).ServeHTTP(w, req)
	return w
}

// postComplete posts a PDU SESSION AUTHENTICATION COMPLETE carrying
// the given (opaque) EAP response bytes.
func (r *secRig) postComplete(t *testing.T, eapResp []byte) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := (&nas.PDUSessionAuthenticationComplete{
		PDUSessionID: testPSI,
		PTI:          0,
		EAPMessage:   nas.EAPMessage{Value: eapResp},
	}).Encode()
	if err != nil {
		t.Fatalf("encode authentication complete: %v", err)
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
	req := httptest.NewRequest(http.MethodPost,
		"/sm-contexts/"+testRef+"/modify", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	Router(r.h).ServeHTTP(w, req)
	return w
}

// --- trigger + T3590 arm ------------------------------------------------------

// TestCreate_SecondaryAuth_CommandNotAccept — a secured DNN's Create
// answers 201 but the first downlink N1 is the PDU SESSION
// AUTHENTICATION COMMAND (TS 24.501 §6.3.1.2.1: PTI 0, EAP message
// IE = the DN's EAP-request, T3590 armed, no N2) and the context sits
// in PENDING-SECONDARY-AUTH with everything a peer replica needs.
func TestCreate_SecondaryAuth_CommandNotAccept(t *testing.T) {
	r := newSecRig(t, &fakeDNAAA{
		start: dnaaa.Exchange{SessionID: "aaa-1", Result: dnaaa.ResultChallenge, EAP: eapReq1},
	})
	w := r.postCreate(t, securedDNN)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", w.Code, w.Body.String())
	}

	n1s := r.amf.waitN1(t, 1)
	n1 := n1s[0]
	if n1[3] != nas.MessageTypePDUSessionAuthenticationCommand {
		t.Fatalf("first N1 type = %#x, want AUTHENTICATION COMMAND (197)", n1[3])
	}
	if n1[2] != 0 {
		t.Fatalf("PTI = %d, want 0 (§6.3.1.2.1 no PTI assigned)", n1[2])
	}
	var cmd nas.PDUSessionAuthenticationCommand
	if err := cmd.Decode(n1[4:]); err != nil {
		t.Fatalf("decode command: %v", err)
	}
	if !bytes.Equal(cmd.EAPMessage.Value, eapReq1) {
		t.Fatalf("EAP IE = %x, want the DN-AAA's request verbatim %x", cmd.EAPMessage.Value, eapReq1)
	}
	if n2 := r.amf.lastN2(t); len(n2) != 0 {
		t.Fatalf("AUTHENTICATION COMMAND carried N2 (%d bytes) — none exists during EAP", len(n2))
	}

	arm := lastArm(t, r.sched)
	if arm.op.ID != TimerT3590 || arm.op.After != timers.T3590 || arm.op.OnFire.Type != EventT3590Expired {
		t.Fatalf("armed %+v, want T3590/%v/EventT3590Expired", arm.op, timers.T3590)
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != pendingSecondaryAuth || !bytes.Equal(smCtx.PendingN1, n1) ||
		smCtx.SecAuthSessionID != "aaa-1" || smCtx.N1Retransmits != 0 {
		t.Fatalf("pending state = %q/%d bytes/%q/%d, want SECONDARY-AUTH with the sent payload",
			smCtx.PendingProc, len(smCtx.PendingN1), smCtx.SecAuthSessionID, smCtx.N1Retransmits)
	}
}

// TestCreate_LegacyDNN_ByteIdentical — config off for the DNN ⇒ zero
// behavioral change: the accept bytes with secondary auth configured
// (for a different DNN) equal the accept bytes without the feature.
func TestCreate_LegacyDNN_ByteIdentical(t *testing.T) {
	// Rig A: feature enabled for "corp" only; establish "internet".
	ra := newSecRig(t, &fakeDNAAA{})
	if w := ra.postCreate(t, "internet"); w.Code != http.StatusCreated {
		t.Fatalf("A: status %d", w.Code)
	}
	acceptA := ra.amf.waitN1(t, 1)[0]

	// Rig B: feature entirely absent.
	rb := newSecRig(t, &fakeDNAAA{})
	rb.h.dnaaa, rb.h.secAuthDNNs = nil, nil
	if w := rb.postCreate(t, "internet"); w.Code != http.StatusCreated {
		t.Fatalf("B: status %d", w.Code)
	}
	acceptB := rb.amf.waitN1(t, 1)[0]

	if acceptA[3] != nas.MessageTypePDUSessionEstablishmentAccept {
		t.Fatalf("legacy first N1 type = %#x, want ESTABLISHMENT ACCEPT", acceptA[3])
	}
	if !bytes.Equal(acceptA, acceptB) {
		t.Fatalf("legacy accept changed with secondary auth configured:\n got %x\nwant %x", acceptA, acceptB)
	}
	var accept nas.PDUSessionEstablishmentAccept
	if err := accept.Decode(acceptA[4:]); err != nil {
		t.Fatalf("decode accept: %v", err)
	}
	if accept.EAPMessage != nil {
		t.Fatal("legacy accept grew an EAP message IE")
	}
}

// --- the EAP loop --------------------------------------------------------------

// TestAuthComplete_MultiRoundThenSuccess — the COMPLETE stops T3590
// (§6.3.1.2.2) and relays to the DN-AAA; a CHALLENGE answer sends the
// next COMMAND (fresh retransmit budget, T3590 restarted); SUCCESS
// clears the pending procedure and the ESTABLISHMENT ACCEPT goes out
// carrying the EAP-success (§6.3.1.1 a) plus the N2 setup, with the
// DN's authorization data persisted.
func TestAuthComplete_MultiRoundThenSuccess(t *testing.T) {
	eapSuccess := dnaaa.Success(2)
	dn := &fakeDNAAA{
		start: dnaaa.Exchange{SessionID: "aaa-1", Result: dnaaa.ResultChallenge, EAP: eapReq1},
		script: []dnaaa.Exchange{
			{Result: dnaaa.ResultChallenge, EAP: eapReq2},
			{Result: dnaaa.ResultSuccess, EAP: eapSuccess, AuthorizationData: map[string]string{"dnProfile": "gold"}},
		},
	}
	r := newSecRig(t, dn)
	if w := r.postCreate(t, securedDNN); w.Code != http.StatusCreated {
		t.Fatalf("create: %d", w.Code)
	}
	r.amf.waitN1(t, 1)

	// Round 1 answer → next COMMAND.
	ueResp1 := []byte{dnaaa.CodeResponse, 1, 0, 6, 0xEE, 0x01}
	if w := r.postComplete(t, ueResp1); w.Code != http.StatusOK {
		t.Fatalf("complete 1: %d (%s)", w.Code, w.Body.String())
	}
	if len(r.sched.cancels) == 0 || r.sched.cancels[0].timerID != TimerT3590 {
		t.Fatalf("COMPLETE did not stop T3590 (cancels: %v)", r.sched.cancels)
	}
	n1s := r.amf.waitN1(t, 2)
	var cmd2 nas.PDUSessionAuthenticationCommand
	if n1s[1][3] != nas.MessageTypePDUSessionAuthenticationCommand {
		t.Fatalf("round-2 N1 type = %#x, want AUTHENTICATION COMMAND", n1s[1][3])
	}
	if err := cmd2.Decode(n1s[1][4:]); err != nil || !bytes.Equal(cmd2.EAPMessage.Value, eapReq2) {
		t.Fatalf("round-2 EAP = %x (err %v), want %x", cmd2.EAPMessage.Value, err, eapReq2)
	}
	arm := lastArm(t, r.sched)
	if arm.op.ID != TimerT3590 {
		t.Fatalf("round 2 armed %q, want T3590", arm.op.ID)
	}
	if got := r.loadCtx(t); got.N1Retransmits != 0 || !bytes.Equal(got.PendingN1, n1s[1]) {
		t.Fatalf("round 2 pending = %d/%d bytes, want fresh budget with the new command",
			got.N1Retransmits, len(got.PendingN1))
	}

	// Round 2 answer → SUCCESS → ACCEPT with EAP-success + N2.
	ueResp2 := []byte{dnaaa.CodeResponse, 2, 0, 6, 0xEE, 0x02}
	if w := r.postComplete(t, ueResp2); w.Code != http.StatusOK {
		t.Fatalf("complete 2: %d (%s)", w.Code, w.Body.String())
	}
	n1s = r.amf.waitN1(t, 3)
	accept := n1s[2]
	if accept[3] != nas.MessageTypePDUSessionEstablishmentAccept {
		t.Fatalf("final N1 type = %#x, want ESTABLISHMENT ACCEPT", accept[3])
	}
	var acc nas.PDUSessionEstablishmentAccept
	if err := acc.Decode(accept[4:]); err != nil {
		t.Fatalf("decode accept: %v", err)
	}
	if acc.EAPMessage == nil || !bytes.Equal(acc.EAPMessage.Value, eapSuccess) {
		t.Fatalf("accept EAP IE = %v, want the DN's EAP-success", acc.EAPMessage)
	}
	if n2 := r.amf.lastN2(t); len(n2) == 0 {
		t.Fatal("accept without the N2 setup request transfer")
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != "" || smCtx.SecAuthSessionID != "" {
		t.Fatalf("pending state not cleared: %q/%q", smCtx.PendingProc, smCtx.SecAuthSessionID)
	}
	if smCtx.DNAuthData["dnProfile"] != "gold" {
		t.Fatalf("DN authorization data not persisted: %v", smCtx.DNAuthData)
	}
}

// TestAuthComplete_PassThrough — TS 33.501 §11.1.1/§11.1.2: the SMF
// is a pass-through authenticator. The UE's EAP bytes (garbage method
// type included) must reach the DN-AAA verbatim, correlated to the
// right conversation — the SMF never parses the method payload.
func TestAuthComplete_PassThrough(t *testing.T) {
	dn := &fakeDNAAA{
		start:  dnaaa.Exchange{SessionID: "aaa-9", Result: dnaaa.ResultChallenge, EAP: eapReq1},
		script: []dnaaa.Exchange{{Result: dnaaa.ResultFailure, EAP: dnaaa.Failure(1)}},
	}
	r := newSecRig(t, dn)
	if w := r.postCreate(t, securedDNN); w.Code != http.StatusCreated {
		t.Fatalf("create: %d", w.Code)
	}
	r.amf.waitN1(t, 1)

	// Deliberately NOT a valid EAP packet for any known method —
	// even the framing is unusual (the SMF must not care).
	opaque := []byte{0x7F, 0xFF, 0x00, 0x00, 0x55, 0xAA, 0x55, 0xAA}
	if w := r.postComplete(t, opaque); w.Code != http.StatusOK {
		t.Fatalf("complete: %d (%s)", w.Code, w.Body.String())
	}
	dn.mu.Lock()
	defer dn.mu.Unlock()
	if len(dn.relayed) != 1 || !bytes.Equal(dn.relayed[0], opaque) {
		t.Fatalf("DN-AAA saw %x, want the UE's opaque bytes verbatim %x", dn.relayed, opaque)
	}
	if dn.sessionID[0] != "aaa-9" {
		t.Fatalf("relayed under session %q, want aaa-9", dn.sessionID[0])
	}
}

// TestAuthComplete_Failure_RejectCause29 — DN failure ⇒ the
// establishment is rejected with 5GSM cause #29 "user authentication
// or authorization failed" + the EAP-failure in the EAP message IE
// (TS 24.501 §6.3.1.1 b) and every allocated resource is released.
func TestAuthComplete_Failure_RejectCause29(t *testing.T) {
	eapFail := dnaaa.Failure(1)
	dn := &fakeDNAAA{
		start:  dnaaa.Exchange{SessionID: "aaa-1", Result: dnaaa.ResultChallenge, EAP: eapReq1},
		script: []dnaaa.Exchange{{Result: dnaaa.ResultFailure, EAP: eapFail}},
	}
	r := newSecRig(t, dn)
	if w := r.postCreate(t, securedDNN); w.Code != http.StatusCreated {
		t.Fatalf("create: %d", w.Code)
	}
	r.amf.waitN1(t, 1)

	if w := r.postComplete(t, []byte{dnaaa.CodeResponse, 1, 0, 5, 0xEE}); w.Code != http.StatusOK {
		t.Fatalf("complete: %d (%s)", w.Code, w.Body.String())
	}
	n1s := r.amf.waitN1(t, 2)
	rej := n1s[1]
	if rej[3] != nas.MessageTypePDUSessionEstablishmentReject {
		t.Fatalf("N1 type = %#x, want ESTABLISHMENT REJECT", rej[3])
	}
	if rej[2] != 1 {
		t.Fatalf("reject PTI = %d, want 1 (echoes the UE's establishment PTI)", rej[2])
	}
	var out nas.PDUSessionEstablishmentReject
	if err := out.Decode(rej[4:]); err != nil {
		t.Fatalf("decode reject: %v", err)
	}
	if out.Cause5GSM.Value != gsmCauseAuthFailed {
		t.Fatalf("5GSM cause = #%d, want #29", out.Cause5GSM.Value)
	}
	if out.EAPMessage == nil || !bytes.Equal(out.EAPMessage.Value, eapFail) {
		t.Fatalf("reject EAP IE = %v, want the DN's EAP-failure", out.EAPMessage)
	}
	// Resources released, record gone.
	if r.n4c.deletions != 1 || r.pcf.deletions != 1 || r.ip.releases != 1 {
		t.Fatalf("teardown = n4:%d pcf:%d ip:%d, want 1/1/1",
			r.n4c.deletions, r.pcf.deletions, r.ip.releases)
	}
	if _, err := r.h.load(context.Background(), testRef); err == nil {
		t.Fatal("SM context still present after auth-failure reject")
	}
}

// --- T3590 supervision ----------------------------------------------------------

// TestT3590_RetransmitFourTimesThenAbort — TS 24.501 §6.3.1.2.3 a):
// four retransmissions of the persisted AUTHENTICATION COMMAND, then
// the fifth expiry aborts the procedure — and with it the
// establishment it gates: resources released, record dropped.
func TestT3590_RetransmitFourTimesThenAbort(t *testing.T) {
	r := newSecRig(t, &fakeDNAAA{
		start: dnaaa.Exchange{SessionID: "aaa-1", Result: dnaaa.ResultChallenge, EAP: eapReq1},
	})
	if w := r.postCreate(t, securedDNN); w.Code != http.StatusCreated {
		t.Fatalf("create: %d", w.Code)
	}
	pending := append([]byte(nil), r.loadCtx(t).PendingN1...)
	first := r.amf.waitN1(t, 1)

	for i := 1; i <= timers.NASMaxRetransmit; i++ {
		r.fire(EventT3590Expired)
		n1s := r.amf.waitN1(t, len(first)+i)
		if !bytes.Equal(n1s[len(n1s)-1], pending) {
			t.Fatalf("expiry %d: retransmitted payload differs from pending", i)
		}
		if got := r.loadCtx(t).N1Retransmits; got != i {
			t.Fatalf("expiry %d: persisted count = %d, want %d", i, got, i)
		}
		if arm := lastArm(t, r.sched); arm.op.ID != TimerT3590 {
			t.Fatalf("expiry %d: re-armed %q, want T3590", i, arm.op.ID)
		}
	}

	// Fifth expiry: abort — no resend, resources torn down, record gone.
	r.fire(EventT3590Expired)
	r.amf.mu.Lock()
	sent := len(r.amf.n1s)
	r.amf.mu.Unlock()
	if sent != 1+timers.NASMaxRetransmit {
		t.Fatalf("fifth expiry resent (transfers = %d)", sent)
	}
	if r.n4c.deletions != 1 || r.pcf.deletions != 1 || r.ip.releases != 1 {
		t.Fatalf("abort teardown = n4:%d pcf:%d ip:%d, want 1/1/1",
			r.n4c.deletions, r.pcf.deletions, r.ip.releases)
	}
	if _, err := r.h.load(context.Background(), testRef); err == nil {
		t.Fatal("SM context still present after fifth T3590 expiry")
	}
}

// TestPodRestartMidEAP_Resume — the stateless north-star: replica A
// dies mid-EAP; replica B (same UDSF record, fresh process) serves
// the T3590 fire by retransmitting the persisted COMMAND with the
// SAME EAP Identifier (§6.3.1.2.3 a) — the resume the UE tolerates
// per RFC 3748 §4.1 retransmission semantics), then completes the
// procedure to ACCEPT.
func TestPodRestartMidEAP_Resume(t *testing.T) {
	eapSuccess := dnaaa.Success(1)
	dn := &fakeDNAAA{
		start:  dnaaa.Exchange{SessionID: "aaa-1", Result: dnaaa.ResultChallenge, EAP: eapReq1},
		script: []dnaaa.Exchange{{Result: dnaaa.ResultSuccess, EAP: eapSuccess}},
	}
	ra := newSecRig(t, dn)
	if w := ra.postCreate(t, securedDNN); w.Code != http.StatusCreated {
		t.Fatalf("create: %d", w.Code)
	}
	ra.amf.waitN1(t, 1)
	pending := append([]byte(nil), ra.loadCtx(t).PendingN1...)

	// Replica B: same fakeState (the UDSF), everything else fresh.
	rb := newSecRig(t, dn)
	rb.st.recs = ra.st.recs
	rb.h = New(Config{DefaultQFI: 1}, rb.st, rb.ip, rb.n4c, rb.pcf, rb.amf, nil).
		WithTimers(rb.sched).
		WithSecondaryAuth(dn, map[string]bool{securedDNN: true})

	// The leader-owned T3590 fire lands on B.
	rb.fire(EventT3590Expired)
	n1s := rb.amf.waitN1(t, 1)
	if !bytes.Equal(n1s[0], pending) {
		t.Fatalf("replica B retransmitted %x, want the persisted command %x", n1s[0], pending)
	}
	if got := rb.loadCtx(t).N1Retransmits; got != 1 {
		t.Fatalf("persisted retransmit count = %d, want 1", got)
	}

	// The UE answers replica B; the procedure concludes there.
	if w := rb.postComplete(t, []byte{dnaaa.CodeResponse, 1, 0, 5, 0xEE}); w.Code != http.StatusOK {
		t.Fatalf("complete on B: %d (%s)", w.Code, w.Body.String())
	}
	n1s = rb.amf.waitN1(t, 2)
	if n1s[1][3] != nas.MessageTypePDUSessionEstablishmentAccept {
		t.Fatalf("B's final N1 type = %#x, want ESTABLISHMENT ACCEPT", n1s[1][3])
	}
	var acc nas.PDUSessionEstablishmentAccept
	if err := acc.Decode(n1s[1][4:]); err != nil || acc.EAPMessage == nil {
		t.Fatalf("accept decode %v / EAP IE %v — want the EAP-success riding the accept", err, acc.EAPMessage)
	}
}

// TestRelease_DuringSecondaryAuth_AbortsAuth — TS 24.501 §6.3.1.2.3
// b): a release colliding with the authentication procedure aborts
// the authentication (T3590 stopped) and proceeds with the release.
func TestRelease_DuringSecondaryAuth_AbortsAuth(t *testing.T) {
	r := newSecRig(t, &fakeDNAAA{
		start: dnaaa.Exchange{SessionID: "aaa-1", Result: dnaaa.ResultChallenge, EAP: eapReq1},
	})
	if w := r.postCreate(t, securedDNN); w.Code != http.StatusCreated {
		t.Fatalf("create: %d", w.Code)
	}
	r.amf.waitN1(t, 1)

	req := httptest.NewRequest(http.MethodPost, "/sm-contexts/"+testRef+"/release", nil)
	w := httptest.NewRecorder()
	Router(r.h).ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("release: %d (%s)", w.Code, w.Body.String())
	}
	var sawT3590Cancel bool
	for _, c := range r.sched.cancels {
		if c.timerID == TimerT3590 {
			sawT3590Cancel = true
		}
	}
	if !sawT3590Cancel {
		t.Fatalf("release did not stop T3590 (cancels: %v)", r.sched.cancels)
	}
	if r.n4c.deletions != 1 {
		t.Fatalf("n4 deletions = %d, want 1", r.n4c.deletions)
	}
}
