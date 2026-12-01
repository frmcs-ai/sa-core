// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smsf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	chfgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nchf_convergedcharging"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmsf_smservice"
	"github.com/makemytechnology/mmt-studio-core/nf/chf"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/nassms"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// moRelayPayload is a real MO relay payload — RP-DATA → SMS-SUBMIT to
// "+123" with 8-bit "Hi" (same bytes as app_test.go).
var moRelayPayload = []byte{
	0x00, 0x42, 0x00, 0x00, 0x0B,
	0x01, 0x00, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x04, 0x02, 0x48, 0x69,
}

// fakeCHF is a recording Nchf_ConvergedCharging stub: it captures the
// exact ChargingDataRequest bodies of Create and Release and can be
// flipped into failure mode (503) to prove the SMSF's best-effort
// posture.
type fakeCHF struct {
	mu       sync.Mutex
	creates  []chfgen.ChargingDataRequest
	releases []chfgen.ChargingDataRequest
	fail     atomic.Bool
	srv      *httptest.Server
}

func newFakeCHF(t *testing.T) *fakeCHF {
	t.Helper()
	f := &fakeCHF{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /nchf-convergedcharging/v3/chargingdata", func(w http.ResponseWriter, r *http.Request) {
		if f.fail.Load() {
			http.Error(w, "chf down", http.StatusServiceUnavailable)
			return
		}
		var req chfgen.ChargingDataRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.creates = append(f.creates, req)
		n := len(f.creates)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location",
			fmt.Sprintf("%s/nchf-convergedcharging/v3/chargingdata/chg-%d", f.srv.URL, n))
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(chfgen.ChargingDataResponse{
			InvocationSequenceNumber: req.InvocationSequenceNumber,
			InvocationTimeStamp:      time.Now().UTC(),
		})
	})
	mux.HandleFunc("POST /nchf-convergedcharging/v3/chargingdata/{ref}/release", func(w http.ResponseWriter, r *http.Request) {
		if f.fail.Load() {
			http.Error(w, "chf down", http.StatusServiceUnavailable)
			return
		}
		var req chfgen.ChargingDataRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.releases = append(f.releases, req)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	f.srv = httptest.NewServer(mux)
	return f
}

func (f *fakeCHF) counts() (creates, releases int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.creates), len(f.releases)
}

func (f *fakeCHF) create(i int) chfgen.ChargingDataRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates[i]
}

func (f *fakeCHF) release(i int) chfgen.ChargingDataRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.releases[i]
}

// activateUE PUTs the SMS UE context and asserts 201.
func activateUE(t *testing.T, sbiAddr, base string) {
	t.Helper()
	data := gen.UeSmsContextData{AccessType: gen.AccessType("3GPP_ACCESS"), AmfId: uuid.New()}
	raw, _ := json.Marshal(data)
	req, _ := http.NewRequest(http.MethodPut, "http://"+sbiAddr+base, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT ue-contexts: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Activate: status %d, want 201", resp.StatusCode)
	}
}

// TestSMSF_MOCharging_RealCHF drives MO SMS charging against the REAL
// CHF handlers (Valkey → UDSF → CHF → SMSF): the uplink relay must
// charge one SMS event via Create+Release (TS 32.291 §5.2.2.2 /
// §5.2.2.4), the sms-log record must carry the chargingDataRef, and
// the CHF must have written a CDR with Consumer=SMSF and TotalUsed=1
// — proof the SMSF's requests are exactly what the real CHF accepts.
func TestSMSF_MOCharging_RealCHF(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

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

	// The real CHF.
	chfApp, err := chf.NewWithDeps(1<<30, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("chf.NewWithDeps: %v", err)
	}
	chfCtx, cancelCHF := context.WithCancel(context.Background())
	chfDone := make(chan error, 1)
	go func() { chfDone <- chfApp.Run(chfCtx) }()
	defer func() { cancelCHF(); <-chfDone }()
	waitReady(t, chfApp.ProbeAddr())

	// SMSF with charging wired.
	app, err := smsf.New(smsf.Config{
		UDSF: state.Config{
			Endpoint:        udsfEP,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		CHFEndpoint: "http://" + chfApp.SBIAddr(),
		SBIAddr:     "127.0.0.1:0",
		ProbeAddr:   "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("smsf.New: %v", err)
	}
	appCtx, cancelApp := context.WithCancel(context.Background())
	appDone := make(chan error, 1)
	go func() { appDone <- app.Run(appCtx) }()
	defer func() { cancelApp(); <-appDone }()
	waitReady(t, app.ProbeAddr())

	const supi = "imsi-001010000000001"
	base := "/nsmsf-sms/v2/ue-contexts/" + supi
	activateUE(t, app.SBIAddr(), base)

	// MO relay — charged on acceptance.
	rec, _ := json.Marshal(gen.SmsRecordData{SmsRecordId: "rec-mo-1", SmsPayload: &moRelayPayload})
	up, err := http.Post("http://"+app.SBIAddr()+base+"/sendsms", "application/json", bytes.NewReader(rec))
	if err != nil {
		t.Fatalf("POST sendsms: %v", err)
	}
	_ = up.Body.Close()
	if up.StatusCode != http.StatusNoContent {
		t.Fatalf("UplinkSMS: status %d, want 204", up.StatusCode)
	}

	// The sms-log record must carry the chargingDataRef …
	stCli, err := state.New(state.Config{
		Endpoint:        udsfEP,
		APIVersion:      "v1",
		RequestTimeout:  5 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := stCli.Start(ctx); err != nil {
		t.Fatalf("state client Start: %v", err)
	}
	logRec, err := stCli.GetRecord(ctx, "smsf", "sms-log", "rec-mo-1")
	if err != nil {
		t.Fatalf("sms-log record: %v", err)
	}
	var msg struct {
		ChargingRef string `json:"chargingRef"`
	}
	if err := json.Unmarshal(logRec.Body, &msg); err != nil {
		t.Fatalf("decode sms-log record: %v", err)
	}
	if msg.ChargingRef == "" {
		t.Fatal("sms-log record has no chargingRef — MO event was not charged")
	}

	// … and the CHF must have closed the session into a CDR keyed by
	// that ref: Consumer=SMSF, one unit used, correct SUPI.
	cdrRec, err := stCli.GetRecord(ctx, "chf", "cdrs", msg.ChargingRef)
	if err != nil {
		t.Fatalf("CDR %s: %v (real CHF rejected or never released the SMS event)", msg.ChargingRef, err)
	}
	var cdr struct {
		SUPI      string `json:"supi"`
		Consumer  string `json:"consumer"`
		TotalUsed int64  `json:"totalUsed"`
	}
	if err := json.Unmarshal(cdrRec.Body, &cdr); err != nil {
		t.Fatalf("decode CDR: %v", err)
	}
	if cdr.Consumer != "SMSF" {
		t.Fatalf("CDR consumer = %q, want SMSF", cdr.Consumer)
	}
	if cdr.SUPI != supi {
		t.Fatalf("CDR supi = %q, want %q", cdr.SUPI, supi)
	}
	if cdr.TotalUsed != 1 {
		t.Fatalf("CDR totalUsed = %d, want 1 (one unit = one short message)", cdr.TotalUsed)
	}
}

// TestSMSF_Charging_ChargePoints pins the SMS charge points against a
// recording CHF stub (Valkey → UDSF → etcd → fake AMF → fake CHF →
// SMSF with supervision):
//
//   - MO relay charges one event on acceptance (rating group MO,
//     NodeFunctionality SMSF, 1 requested + 1 used unit).
//   - MT delivery does NOT charge on the send attempt, nor on the
//     UE's CP-ACK — only the RP-ACK confirming delivery charges
//     (rating group MT).
//   - A second MT delivery answered with RP-ERROR is NOT charged.
//   - With the CHF failing (503), SMS keeps working (best-effort).
func TestSMSF_Charging_ChargePoints(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()
	etcdEP, downEtcd := startEtcd(t, ctx)
	defer downEtcd()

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

	amf := newFakeAMF(t)
	defer amf.srv.Close()
	chfStub := newFakeCHF(t)
	defer chfStub.srv.Close()

	app, err := smsf.New(smsf.Config{
		UDSF: state.Config{
			Endpoint:        udsfEP,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		Etcd: leader.Config{
			Endpoints:        []string{etcdEP},
			DialTimeout:      5 * time.Second,
			SessionTTL:       5,
			OperationTimeout: 3 * time.Second,
		},
		SchedulerPrefix: "/mmt/smsf-charging-test/timers/",
		AMFEndpoint:     amf.srv.URL,
		CHFEndpoint:     chfStub.srv.URL,
		SBIAddr:         "127.0.0.1:0",
		ProbeAddr:       "127.0.0.1:0",
		MetricsAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("smsf.New: %v", err)
	}
	appCtx, cancelApp := context.WithCancel(context.Background())
	appDone := make(chan error, 1)
	go func() { appDone <- app.Run(appCtx) }()
	defer func() { cancelApp(); <-appDone }()
	waitReady(t, app.ProbeAddr())

	const supi = "imsi-001010000000001"
	base := "/nsmsf-sms/v2/ue-contexts/" + supi
	activateUE(t, app.SBIAddr(), base)

	postSMS := func(recID string, payload []byte) int {
		rec, _ := json.Marshal(gen.SmsRecordData{SmsRecordId: recID, SmsPayload: &payload})
		up, err := http.Post("http://"+app.SBIAddr()+base+"/sendsms", "application/json", bytes.NewReader(rec))
		if err != nil {
			t.Fatalf("POST sendsms (%s): %v", recID, err)
		}
		_ = up.Body.Close()
		return up.StatusCode
	}
	deliverMT := func(text string) {
		mtBody, _ := json.Marshal(map[string]any{
			"scAddress":    "+12065550100",
			"originMsisdn": "+447700900123",
			"text":         text,
		})
		mtResp, err := http.Post("http://"+app.SBIAddr()+base+"/mt-sms", "application/json", bytes.NewReader(mtBody))
		if err != nil {
			t.Fatalf("POST mt-sms: %v", err)
		}
		_ = mtResp.Body.Close()
		if mtResp.StatusCode != http.StatusOK {
			t.Fatalf("DeliverMT: status %d, want 200", mtResp.StatusCode)
		}
	}

	// --- MO relay charges on acceptance -----------------------------
	if code := postSMS("rec-mo-1", moRelayPayload); code != http.StatusNoContent {
		t.Fatalf("MO UplinkSMS: status %d, want 204", code)
	}
	creates, releases := chfStub.counts()
	if creates != 1 || releases != 1 {
		t.Fatalf("after MO accept: creates=%d releases=%d, want 1/1", creates, releases)
	}
	moCreate := chfStub.create(0)
	if got := string(moCreate.NfConsumerIdentification.NodeFunctionality); got != "SMSF" {
		t.Fatalf("MO create nodeFunctionality = %q, want SMSF (TS 32.291 §6.1.6.3.4)", got)
	}
	if moCreate.SubscriberIdentifier == nil || *moCreate.SubscriberIdentifier != supi {
		t.Fatalf("MO create subscriberIdentifier = %v, want %q", moCreate.SubscriberIdentifier, supi)
	}
	if moCreate.MultipleUnitUsage == nil || len(*moCreate.MultipleUnitUsage) != 1 {
		t.Fatalf("MO create multipleUnitUsage = %v, want exactly one entry", moCreate.MultipleUnitUsage)
	}
	moMU := (*moCreate.MultipleUnitUsage)[0]
	if moMU.RatingGroup != 20 {
		t.Fatalf("MO create ratingGroup = %d, want 20 (MO)", moMU.RatingGroup)
	}
	if moMU.RequestedUnit == nil || moMU.RequestedUnit.TotalVolume == nil || *moMU.RequestedUnit.TotalVolume != 1 {
		t.Fatalf("MO create requestedUnit = %+v, want 1 unit", moMU.RequestedUnit)
	}
	moRel := chfStub.release(0)
	relMU := (*moRel.MultipleUnitUsage)[0]
	if relMU.UsedUnitContainer == nil || len(*relMU.UsedUnitContainer) != 1 ||
		(*relMU.UsedUnitContainer)[0].TotalVolume == nil || *(*relMU.UsedUnitContainer)[0].TotalVolume != 1 {
		t.Fatalf("MO release usedUnitContainer = %+v, want 1 unit used", relMU.UsedUnitContainer)
	}

	// --- MT: no charge on send attempt or CP-ACK --------------------
	deliverMT("charge me on RP-ACK")
	if c, _ := chfStub.counts(); c != 1 {
		t.Fatalf("after MT send attempt: creates=%d, want 1 (send attempt must not charge)", c)
	}
	if code := postSMS("cp-ack-1", nassms.BuildCPAck(0x08)); code != http.StatusNoContent {
		t.Fatalf("CP-ACK uplink: status %d, want 204", code)
	}
	if c, _ := chfStub.counts(); c != 1 {
		t.Fatalf("after CP-ACK: creates=%d, want 1 (CP-ACK must not charge)", c)
	}

	// --- MT: RP-ACK (confirmed delivery) charges ---------------------
	rpAck := nassms.EncodeCPData(0x08, []byte{nassms.RPAckMSToNet, 0x01})
	if code := postSMS("rp-ack-1", rpAck); code != http.StatusNoContent {
		t.Fatalf("RP-ACK uplink: status %d, want 204", code)
	}
	creates, releases = chfStub.counts()
	if creates != 2 || releases != 2 {
		t.Fatalf("after MT RP-ACK: creates=%d releases=%d, want 2/2 (confirmed delivery charges once)", creates, releases)
	}
	mtCreate := chfStub.create(1)
	if rg := (*mtCreate.MultipleUnitUsage)[0].RatingGroup; rg != 21 {
		t.Fatalf("MT create ratingGroup = %d, want 21 (MT)", rg)
	}

	// --- MT: RP-ERROR (failed delivery) must NOT charge --------------
	deliverMT("this one fails")
	if code := postSMS("cp-ack-2", nassms.BuildCPAck(0x08)); code != http.StatusNoContent {
		t.Fatalf("CP-ACK uplink (2nd MT): status %d, want 204", code)
	}
	// RP-ERROR ref=0x01, RP-Cause len=1 cause=41 (temporary failure).
	rpErr := nassms.EncodeCPData(0x08, []byte{nassms.RPErrorMSToNet, 0x01, 0x01, 41})
	if code := postSMS("rp-err-1", rpErr); code != http.StatusNoContent {
		t.Fatalf("RP-ERROR uplink: status %d, want 204", code)
	}
	if c, _ := chfStub.counts(); c != 2 {
		t.Fatalf("after MT RP-ERROR: creates=%d, want 2 (failed delivery must not charge)", c)
	}

	// --- CHF down ⇒ SMS still works (best-effort) --------------------
	chfStub.fail.Store(true)
	if code := postSMS("rec-mo-2", moRelayPayload); code != http.StatusNoContent {
		t.Fatalf("MO UplinkSMS with CHF failing: status %d, want 204 (charging is best-effort)", code)
	}
	if c, _ := chfStub.counts(); c != 2 {
		t.Fatalf("after failed charge: creates=%d, want 2 (503 create must not be recorded)", c)
	}
	// The uncharged relay is still logged — without a chargingRef.
	stCli, err := state.New(state.Config{
		Endpoint:        udsfEP,
		APIVersion:      "v1",
		RequestTimeout:  5 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := stCli.Start(ctx); err != nil {
		t.Fatalf("state client Start: %v", err)
	}
	logRec, err := stCli.GetRecord(ctx, "smsf", "sms-log", "rec-mo-2")
	if err != nil {
		t.Fatalf("sms-log record after CHF failure: %v (relay must survive charging failure)", err)
	}
	var msg struct {
		ChargingRef string `json:"chargingRef"`
	}
	if err := json.Unmarshal(logRec.Body, &msg); err != nil {
		t.Fatalf("decode sms-log record: %v", err)
	}
	if msg.ChargingRef != "" {
		t.Fatalf("uncharged relay carries chargingRef %q, want empty", msg.ChargingRef)
	}

	// CHF fully gone (connection refused) — SMS still works.
	chfStub.srv.Close()
	if code := postSMS("rec-mo-3", moRelayPayload); code != http.StatusNoContent {
		t.Fatalf("MO UplinkSMS with CHF gone: status %d, want 204 (charging is best-effort)", code)
	}
}
