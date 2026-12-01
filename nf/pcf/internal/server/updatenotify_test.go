// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	udrgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/server"
)

const (
	testSUPI = "imsi-001010000000001"
	testDNN  = "internet"
	testSD   = "010203"
)

// smfStub is an httptest SMF that records UpdateNotify posts (the
// {notificationUri}/update callback, TS 29.512 §4.2.3.2).
type smfStub struct {
	mu     sync.Mutex
	paths  []string
	bodies [][]byte
	status int
	srv    *httptest.Server
}

func newSMFStub() *smfStub {
	s := &smfStub{status: http.StatusNoContent}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.paths = append(s.paths, r.Method+" "+r.URL.Path)
		s.bodies = append(s.bodies, body)
		st := s.status
		s.mu.Unlock()
		w.WriteHeader(st)
	}))
	return s
}

func (s *smfStub) calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...)
}

func (s *smfStub) fail() {
	s.mu.Lock()
	s.status = http.StatusInternalServerError
	s.mu.Unlock()
}

func (s *smfStub) recover() {
	s.mu.Lock()
	s.status = http.StatusNoContent
	s.mu.Unlock()
}

// createBoundSMPolicy establishes an SM Policy Association whose
// notificationUri points at the SMF stub.
func createBoundSMPolicy(t *testing.T, h http.Handler, notifURI string) {
	t.Helper()
	sd := testSD
	ctxData := npcf.SmPolicyContextData{
		Supi:            testSUPI,
		PduSessionId:    5,
		Dnn:             testDNN,
		NotificationUri: common.Uri(notifURI),
		SliceInfo:       &common.Snssai{Sst: 1, Sd: &sd},
	}
	raw, _ := json.Marshal(ctxData)
	req := httptest.NewRequest(http.MethodPost, "/sm-policies", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("CreateSMPolicy: status %d (body %s)", rec.Code, rec.Body.String())
	}
}

// postAppSession drives the Npcf_PolicyAuthorization create with the
// given binding info; returns the response status.
func postAppSession(t *testing.T, h http.Handler, supi, dnn string) int {
	t.Helper()
	req := &pa.AppSessionContextReqData{NotifUri: "http://af.test/cb"}
	if supi != "" {
		s := common.Supi(supi)
		req.Supi = &s
	}
	if dnn != "" {
		req.Dnn = &dnn
	}
	sd := testSD
	req.SliceInfo = &common.Snssai{Sst: 1, Sd: &sd}
	raw, _ := json.Marshal(pa.AppSessionContext{AscReqData: req})
	httpReq := httptest.NewRequest(http.MethodPost, "/app-sessions", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httpReq)
	return rec.Code
}

// onlineUDRData flips online charging on for (sst=1/sd, dnn) — a
// decision change relative to the offline-only YAML baseline.
func onlineUDRData() *udrgen.SmPolicyData {
	online := true
	sd := testSD
	return &udrgen.SmPolicyData{
		SmPolicySnssaiData: map[string]udrgen.SmPolicySnssaiData{
			"1-010203": {
				Snssai: common.Snssai{Sst: 1, Sd: &sd},
				SmPolicyDnnData: &map[string]udrgen.SmPolicyDnnData{
					testDNN: {Dnn: testDNN, Online: &online},
				},
			},
		},
	}
}

func storedDecision(t *testing.T, mem *memState, smPolicyId string) npcf.SmPolicyDecision {
	t.Helper()
	rec, err := mem.GetRecord(context.Background(), "pcf", "sm-policies", smPolicyId)
	if err != nil {
		t.Fatalf("association %s not in state: %v", smPolicyId, err)
	}
	var assoc server.Association
	if err := json.Unmarshal(rec.Body, &assoc); err != nil {
		t.Fatalf("decode association: %v", err)
	}
	return assoc.Decision
}

// TestUpdateNotify_AFTrigger proves the TS 29.513 loop: an AF
// app-session create that session-binds (§6.2: SUPI + DNN + S-NSSAI)
// to an existing SM Policy Association re-derives the decision (YAML +
// UDR overlay) and sends exactly one UpdateNotify with the re-derived
// decision to the SMF's registered notificationUri; an unchanged
// decision or an unbound app-session sends none.
func TestUpdateNotify_AFTrigger(t *testing.T) {
	stub := newSMFStub()
	defer stub.srv.Close()

	pol := loadTestPolicy(t) // offline-only baseline
	mem := newMemState()
	h := server.New(pol, mem, nil).
		WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{}))
	smRouter, paRouter := server.Router(h), server.PolicyAuthRouter(h)

	createBoundSMPolicy(t, smRouter, stub.srv.URL+"/callbacks/sm-policy/ref1")

	// Operator flips online charging on in the UDR after establishment
	// — the next re-evaluation derives a changed decision.
	h.WithUDR(&fakeUDR{data: onlineUDRData()})

	// Unbound SUPI: no association → no notify.
	if code := postAppSession(t, paRouter, "imsi-999990000000009", testDNN); code != http.StatusCreated {
		t.Fatalf("app-session (unbound) status %d", code)
	}
	// No SUPI at all: session binding impossible → no notify.
	if code := postAppSession(t, paRouter, "", testDNN); code != http.StatusCreated {
		t.Fatalf("app-session (no supi) status %d", code)
	}
	// DNN mismatch: binding parameters must all match → no notify.
	if code := postAppSession(t, paRouter, testSUPI, "ims"); code != http.StatusCreated {
		t.Fatalf("app-session (dnn mismatch) status %d", code)
	}
	if got := stub.calls(); len(got) != 0 {
		t.Fatalf("unbound app-sessions must not notify; got %v", got)
	}

	// Bound app-session: exactly one UpdateNotify with the re-derived
	// decision.
	if code := postAppSession(t, paRouter, testSUPI, testDNN); code != http.StatusCreated {
		t.Fatalf("app-session (bound) status %d", code)
	}
	calls := stub.calls()
	if len(calls) != 1 {
		t.Fatalf("bound app-session: %d notifies, want exactly 1 (%v)", len(calls), calls)
	}
	if want := "POST /callbacks/sm-policy/ref1/update"; calls[0] != want {
		t.Fatalf("notify = %q, want %q", calls[0], want)
	}
	var notif struct {
		ResourceUri      string                 `json:"resourceUri"`
		SmPolicyDecision *npcf.SmPolicyDecision `json:"smPolicyDecision"`
	}
	if err := json.Unmarshal(stub.bodies[0], &notif); err != nil {
		t.Fatalf("decode notify body: %v", err)
	}
	if notif.SmPolicyDecision == nil || notif.SmPolicyDecision.Online == nil || !*notif.SmPolicyDecision.Online {
		t.Fatalf("notify must carry the re-derived decision (online=true): %s", stub.bodies[0])
	}
	if want := "/npcf-smpolicycontrol/v1/sm-policies/" + testSUPI + "-5"; notif.ResourceUri == "" || !bytes.Contains([]byte(notif.ResourceUri), []byte(want)) {
		t.Fatalf("resourceUri = %q, want suffix %q", notif.ResourceUri, want)
	}
	// The association holds the notified decision.
	dec := storedDecision(t, mem, testSUPI+"-5")
	if dec.Online == nil || !*dec.Online {
		t.Fatalf("association decision not updated: %+v", dec)
	}

	// Same trigger again: decision unchanged → no second notify (no
	// gratuitous PDU session modification procedures).
	if code := postAppSession(t, paRouter, testSUPI, testDNN); code != http.StatusCreated {
		t.Fatalf("app-session (repeat) status %d", code)
	}
	if got := stub.calls(); len(got) != 1 {
		t.Fatalf("unchanged decision must not re-notify; got %d calls", len(got))
	}
}

// TestUpdateNotify_FailureKeepsStateConsistent proves a failed notify
// never corrupts the association: the AF request still succeeds, the
// stored decision is untouched (so change-detection retries the same
// delivery on the next trigger — the SMF handler is idempotent), and
// once the SMF recovers, the notify lands and the decision is
// recorded.
func TestUpdateNotify_FailureKeepsStateConsistent(t *testing.T) {
	stub := newSMFStub()
	defer stub.srv.Close()
	stub.fail() // SMF answers 500 to every notify

	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil).
		WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{}))
	smRouter, paRouter := server.Router(h), server.PolicyAuthRouter(h)

	createBoundSMPolicy(t, smRouter, stub.srv.URL+"/callbacks/sm-policy/ref1")
	h.WithUDR(&fakeUDR{data: onlineUDRData()})

	if code := postAppSession(t, paRouter, testSUPI, testDNN); code != http.StatusCreated {
		t.Fatalf("app-session must succeed despite notify failure; status %d", code)
	}
	if got := stub.calls(); len(got) != 1 {
		t.Fatalf("notify attempts = %d, want 1", len(got))
	}
	// Association untouched — still the offline-only baseline.
	dec := storedDecision(t, mem, testSUPI+"-5")
	if dec.Online != nil && *dec.Online {
		t.Fatalf("association must be untouched after notify failure: %+v", dec)
	}

	// Next trigger retries the same delivery.
	if code := postAppSession(t, paRouter, testSUPI, testDNN); code != http.StatusCreated {
		t.Fatalf("app-session (retry) status %d", code)
	}
	if got := stub.calls(); len(got) != 2 {
		t.Fatalf("notify attempts after retry = %d, want 2", len(got))
	}

	// SMF recovers → delivery lands and the decision is recorded.
	stub.recover()
	if code := postAppSession(t, paRouter, testSUPI, testDNN); code != http.StatusCreated {
		t.Fatalf("app-session (recovered) status %d", code)
	}
	if got := stub.calls(); len(got) != 3 {
		t.Fatalf("notify attempts after recovery = %d, want 3", len(got))
	}
	dec = storedDecision(t, mem, testSUPI+"-5")
	if dec.Online == nil || !*dec.Online {
		t.Fatalf("association must hold the delivered decision after recovery: %+v", dec)
	}
}
