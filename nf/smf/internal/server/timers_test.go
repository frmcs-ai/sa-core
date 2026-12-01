// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// --- fakes -------------------------------------------------------------------

type fakeState struct{ recs map[string]state.Record }

func newFakeState() *fakeState { return &fakeState{recs: map[string]state.Record{}} }

func (f *fakeState) PutRecord(_ context.Context, _, _, id string, r state.Record) error {
	f.recs[id] = r
	return nil
}

func (f *fakeState) GetRecord(_ context.Context, _, _, id string) (state.Record, error) {
	r, ok := f.recs[id]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return r, nil
}

func (f *fakeState) DeleteRecord(_ context.Context, _, _, id string) error {
	if _, ok := f.recs[id]; !ok {
		return state.ErrNotFound
	}
	delete(f.recs, id)
	return nil
}

type fakeAMF struct {
	mu      sync.Mutex
	n1s     [][]byte
	n2s     [][]byte
	n2Types []namf.NgapIeType
	// delay simulates a saturated AMF. The DLDR pipeline is REQUIRED
	// not to block its caller on it (the 1M-rerun freeze).
	delay time.Duration
}

func (f *fakeAMF) TransferN1N2(_ context.Context, _ string, _ int, n1, n2 []byte, n2Type namf.NgapIeType, _ *common.Snssai) error {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n1s = append(f.n1s, append([]byte(nil), n1...))
	f.n2s = append(f.n2s, append([]byte(nil), n2...))
	f.n2Types = append(f.n2Types, n2Type)
	return nil
}

// n2Len is the race-safe transfer count — production now calls
// TransferN1N2 from the DLDR worker pool, so tests must not read the
// slices bare while work is in flight.
func (f *fakeAMF) n2Len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.n2s)
}

type armCall struct {
	entityKey string
	op        fsm.TimerOp
}

type cancelCall struct{ entityKey, timerID string }

type fakeSched struct {
	arms    []armCall
	cancels []cancelCall
}

func (f *fakeSched) Arm(_ context.Context, entityKey string, op fsm.TimerOp) error {
	f.arms = append(f.arms, armCall{entityKey, op})
	return nil
}

func (f *fakeSched) Cancel(_ context.Context, entityKey, timerID string) error {
	f.cancels = append(f.cancels, cancelCall{entityKey, timerID})
	return nil
}

type ambrUpdate struct {
	upSEID         uint64
	qerID          uint32
	ulKbps, dlKbps uint64
}

type dlActivation struct {
	upSEID  uint64
	gnbIP   netip.Addr
	gnbTEID uint32
}

type ulclDLCreate struct {
	upSEID uint64
	pdrID  uint16
	n9TEID uint32
}

type ulclULCreate struct {
	upSEID     uint64
	pdrID      uint16
	farID      uint32
	precedence uint32
	flowDescs  []string
	psaTEID    uint32
	psaAddr    netip.Addr
}

type ulclRemove struct {
	upSEID           uint64
	ulPDRID, dlPDRID uint16
	farID            uint32
}

type fakeN4 struct {
	deletions     int
	establishes   []n4.EstablishParams
	ambrUpdates   []ambrUpdate
	activations   []dlActivation
	deactivations []uint64
	flowCreates   [][]n4.QoSFlowParams
	flowReleases  [][]n4.QoSFlowParams
	ulclDLs       []ulclDLCreate
	ulclULs       []ulclULCreate
	ulclRemoves   []ulclRemove
}

func (f *fakeN4) EstablishSession(_ context.Context, p n4.EstablishParams) (n4.EstablishResult, error) {
	f.establishes = append(f.establishes, p)
	res := n4.EstablishResult{UPSEID: 1, N3TEID: 1, N3Addr: netip.MustParseAddr("127.0.0.1")}
	if p.N3TEID != 0 {
		res.N3TEID, res.N3Addr = p.N3TEID, p.N3Addr
	}
	if p.AmbrULKbps > 0 || p.AmbrDLKbps > 0 {
		res.QERID = n4.SessionQERID
	}
	return res, nil
}
func (f *fakeN4) ActivateDownlink(_ context.Context, upSEID uint64, gnbIP netip.Addr, gnbTEID uint32) error {
	f.activations = append(f.activations, dlActivation{upSEID, gnbIP, gnbTEID})
	return nil
}
func (f *fakeN4) DeactivateDownlink(_ context.Context, upSEID uint64) error {
	f.deactivations = append(f.deactivations, upSEID)
	return nil
}
func (f *fakeN4) UpdateSessionAMBR(_ context.Context, upSEID uint64, qerID uint32, ulKbps, dlKbps uint64) error {
	f.ambrUpdates = append(f.ambrUpdates, ambrUpdate{upSEID, qerID, ulKbps, dlKbps})
	return nil
}
func (f *fakeN4) CreateQoSFlows(_ context.Context, _ uint64, _ string, flows []n4.QoSFlowParams) error {
	f.flowCreates = append(f.flowCreates, flows)
	return nil
}
func (f *fakeN4) ReleaseQoSFlows(_ context.Context, _ uint64, flows []n4.QoSFlowParams) error {
	f.flowReleases = append(f.flowReleases, flows)
	return nil
}
func (f *fakeN4) CreateULCLDownlink(_ context.Context, upSEID uint64, pdrID uint16, _ string, n9TEID uint32, n9Addr netip.Addr) (uint32, netip.Addr, error) {
	f.ulclDLs = append(f.ulclDLs, ulclDLCreate{upSEID, pdrID, n9TEID})
	if n9TEID != 0 {
		return n9TEID, n9Addr, nil // CP-provided (recovery)
	}
	return 0x900 + uint32(pdrID), netip.MustParseAddr("127.0.0.1"), nil
}
func (f *fakeN4) CreateULCLUplink(_ context.Context, upSEID uint64, pdrID uint16, farID uint32, precedence uint32, _ string, flowDescs []string, psaTEID uint32, psaAddr netip.Addr) error {
	f.ulclULs = append(f.ulclULs, ulclULCreate{upSEID, pdrID, farID, precedence, flowDescs, psaTEID, psaAddr})
	return nil
}
func (f *fakeN4) RemoveULCL(_ context.Context, upSEID uint64, ulPDRID, dlPDRID uint16, farID uint32) error {
	f.ulclRemoves = append(f.ulclRemoves, ulclRemove{upSEID, ulPDRID, dlPDRID, farID})
	return nil
}
func (f *fakeN4) DeleteSession(context.Context, uint64) error {
	f.deletions++
	return nil
}

type fakePCF struct {
	deletions int
	// updates records every Npcf_SMPolicyControl_Update the SMF sends
	// (the reverse PCC-rule outcome report — n2report.go). err, when set,
	// makes UpdateSMPolicy fail so tests can pin best-effort behaviour.
	updates []pcfUpdate
	err     error
}

type pcfUpdate struct {
	smPolicyID string
	upd        npcf.SmPolicyUpdateContextData
}

func (f *fakePCF) CreateSMPolicy(context.Context, npcf.SmPolicyContextData) (string, *npcf.SmPolicyDecision, error) {
	return "pol-1", nil, nil
}
func (f *fakePCF) DeleteSMPolicy(context.Context, string) error {
	f.deletions++
	return nil
}
func (f *fakePCF) UpdateSMPolicy(_ context.Context, smPolicyID string, upd npcf.SmPolicyUpdateContextData) error {
	f.updates = append(f.updates, pcfUpdate{smPolicyID: smPolicyID, upd: upd})
	return f.err
}

type fakeIPAM struct{ releases int }

// Allocate takes (dnn, upf, supi, pduSessionID): the free-list allocator
// keys the pool per (dnn, upf), because a UE IP is only reachable from
// the UPF that anchors its session.
func (f *fakeIPAM) Allocate(context.Context, string, string, string, int) (netip.Addr, error) {
	return netip.MustParseAddr("10.45.0.1"), nil
}
func (f *fakeIPAM) Release(context.Context, string, string, int) error {
	f.releases++
	return nil
}

// --- harness -----------------------------------------------------------------

const (
	testSUPI = "imsi-001010000000001"
	testPSI  = 5
	testRef  = "imsi-001010000000001-5"
)

type rig struct {
	h     *Handlers
	st    *fakeState
	amf   *fakeAMF
	sched *fakeSched
	n4c   *fakeN4
	pcf   *fakePCF
	ip    *fakeIPAM
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{
		st:    newFakeState(),
		amf:   &fakeAMF{},
		sched: &fakeSched{},
		n4c:   &fakeN4{},
		pcf:   &fakePCF{},
		ip:    &fakeIPAM{},
	}
	r.h = New(Config{DefaultQFI: 1}, r.st, r.ip, r.n4c, r.pcf, r.amf, nil).WithTimers(r.sched)
	return r
}

// enableRuleReports rebuilds the rig's handler with the SMF→PCF
// PCC-rule outcome report enabled (Config.ReportPccRuleOutcome), keeping
// the same fakes. Used by the reverse-path tests.
func (r *rig) enableRuleReports() {
	r.h = New(Config{DefaultQFI: 1, ReportPccRuleOutcome: true}, r.st, r.ip, r.n4c, r.pcf, r.amf, nil).WithTimers(r.sched)
}

// seed puts an ACTIVATED SM context into the fake UDSF.
func (r *rig) seed(t *testing.T, mutate func(*SMContext)) {
	t.Helper()
	smCtx := &SMContext{
		Ref: testRef, SUPI: testSUPI, PDUSessionID: testPSI,
		DNN: "internet", UEIPv4: "10.45.0.1",
		CPSEID: 1, UPSEID: 2, N3TEID: 3, N3Addr: "127.0.0.1",
		SMPolicyID: "pol-1", PTI: 1, UpCnxState: "ACTIVATED",
		AmbrUplink: "200 Mbps", AmbrDownlink: "1 Gbps",
		FiveQI: 9, ARPLevel: 8, DefaultQFI: 1, Created: time.Now().UTC(),
		// Production establishment always records the serving AMF
		// instance (uuid from SmContextCreateData); N1N2 pushes refuse
		// to route without it.
		ServingNfId: "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
	}
	if mutate != nil {
		mutate(smCtx)
	}
	if err := r.h.persist(context.Background(), smCtx); err != nil {
		t.Fatalf("seed: %v", err)
	}
}

func (r *rig) loadCtx(t *testing.T) *SMContext {
	t.Helper()
	smCtx, err := r.h.load(context.Background(), testRef)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return smCtx
}

// postUplinkN1 drives UpdateSmContext with an uplink 5GSM message.
func (r *rig) postUplinkN1(t *testing.T, n1 []byte) *httptest.ResponseRecorder {
	t.Helper()
	updJSON, _ := json.Marshal(map[string]any{
		"n1SmMsg": map[string]any{"contentId": "n1Msg"},
	})
	ct, body, err := sbi.BuildRelated(updJSON, []sbi.BinaryPart{
		{ContentID: "n1Msg", ContentType: sbi.ContentType5GNAS, Body: n1},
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

func (r *rig) fire(evType int) {
	r.h.OnTimerExpired(context.Background(), testRef, fsm.Event{Type: evType})
}

func lastArm(t *testing.T, s *fakeSched) armCall {
	t.Helper()
	if len(s.arms) == 0 {
		t.Fatal("no timer armed")
	}
	return s.arms[len(s.arms)-1]
}

// --- T3591: PDU SESSION MODIFICATION COMMAND (TS 24.501 §6.3.2) --------------

// TestSmPolicyUpdateNotify_ArmsT3591 — arm-on-send: the PCF's
// UpdateNotify makes the SMF send a MODIFICATION COMMAND and start
// T3591 with the pending payload persisted.
func TestSmPolicyUpdateNotify_ArmsT3591(t *testing.T) {
	r := newRig(t)
	r.seed(t, nil)

	req := httptest.NewRequest(http.MethodPost,
		"/sm-policy/"+testRef+"/update",
		bytes.NewReader([]byte(`{"smPolicyDecision":{}}`)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	NotificationRouter(r.h).ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.amf.n1s) != 1 {
		t.Fatalf("N1 transfers = %d, want 1", len(r.amf.n1s))
	}
	n1 := r.amf.n1s[0]
	if len(n1) < 4 || n1[3] != nas.MessageTypePDUSessionModificationCommand {
		t.Fatalf("sent message type %#x, want MODIFICATION COMMAND", n1[3])
	}
	if n1[2] != 0 {
		t.Fatalf("PTI = %d, want 0 (network-requested, no PTI assigned)", n1[2])
	}
	arm := lastArm(t, r.sched)
	if arm.entityKey != testRef || arm.op.ID != TimerT3591 {
		t.Fatalf("armed %q/%q, want %q/T3591", arm.entityKey, arm.op.ID, testRef)
	}
	if arm.op.After != timers.T3591 {
		t.Fatalf("T3591 duration = %v, want %v", arm.op.After, timers.T3591)
	}
	if arm.op.OnFire.Type != EventT3591Expired {
		t.Fatalf("OnFire.Type = %d, want EventT3591Expired", arm.op.OnFire.Type)
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != pendingModify || !bytes.Equal(smCtx.PendingN1, n1) || smCtx.N1Retransmits != 0 {
		t.Fatalf("pending state = (%q, %d bytes, %d), want (MODIFY, sent payload, 0)",
			smCtx.PendingProc, len(smCtx.PendingN1), smCtx.N1Retransmits)
	}
}

// TestModificationComplete_CancelsT3591 — cancel-on-complete: the
// UE's PDU SESSION MODIFICATION COMPLETE stops T3591 (TS 24.501
// §6.3.2.3) and clears the pending bookkeeping.
func TestModificationComplete_CancelsT3591(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) {
		c.PendingProc = pendingModify
		c.PendingN1 = []byte{0x2E, testPSI, 0, nas.MessageTypePDUSessionModificationCommand}
		c.N1Retransmits = 2
	})

	complete := &nas.PDUSessionModificationComplete{PDUSessionID: testPSI, PTI: 0}
	raw, err := complete.Encode()
	if err != nil {
		t.Fatalf("encode complete: %v", err)
	}
	w := r.postUplinkN1(t, raw)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.sched.cancels) != 1 || r.sched.cancels[0].timerID != TimerT3591 {
		t.Fatalf("cancels = %v, want one T3591 cancel", r.sched.cancels)
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != "" || len(smCtx.PendingN1) != 0 || smCtx.N1Retransmits != 0 {
		t.Fatalf("pending state not cleared: %q/%d/%d",
			smCtx.PendingProc, len(smCtx.PendingN1), smCtx.N1Retransmits)
	}
}

// TestT3591_RetransmitFourTimesThenAbort — TS 24.501 §6.3.2.5 a):
// each of the first four expiries resends the command and restarts
// T3591; the fifth aborts the procedure and keeps the session ACTIVE.
func TestT3591_RetransmitFourTimesThenAbort(t *testing.T) {
	r := newRig(t)
	pending := []byte{0x2E, testPSI, 0, nas.MessageTypePDUSessionModificationCommand, 0xAA}
	r.seed(t, func(c *SMContext) {
		c.PendingProc = pendingModify
		c.PendingN1 = pending
	})

	for i := 1; i <= timers.NASMaxRetransmit; i++ {
		r.fire(EventT3591Expired)
		if len(r.amf.n1s) != i {
			t.Fatalf("expiry %d: retransmissions = %d, want %d", i, len(r.amf.n1s), i)
		}
		if !bytes.Equal(r.amf.n1s[i-1], pending) {
			t.Fatalf("expiry %d: retransmitted payload differs from pending", i)
		}
		if got := r.loadCtx(t).N1Retransmits; got != i {
			t.Fatalf("expiry %d: persisted count = %d, want %d", i, got, i)
		}
		arm := lastArm(t, r.sched)
		if arm.op.ID != TimerT3591 {
			t.Fatalf("expiry %d: re-armed %q, want T3591", i, arm.op.ID)
		}
	}
	arms := len(r.sched.arms)

	// Fifth expiry: abort — no resend, no re-arm, pending cleared,
	// session context retained (PDU SESSION ACTIVE).
	r.fire(EventT3591Expired)
	if len(r.amf.n1s) != timers.NASMaxRetransmit {
		t.Fatalf("fifth expiry resent (transfers = %d)", len(r.amf.n1s))
	}
	if len(r.sched.arms) != arms {
		t.Fatal("fifth expiry re-armed T3591")
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != "" || len(smCtx.PendingN1) != 0 {
		t.Fatalf("procedure not aborted: pending %q", smCtx.PendingProc)
	}
}

// --- UE-requested PDU session modification (TS 24.501 §6.4.2) ----------------

// uePTI is the PTI the UE allocates for its UE-requested procedure
// (TS 24.501 §6.4.2.2) — distinct from the network-requested PTI 0.
const uePTI = 7

// TestUEModificationRequest_Accepted_CommandsUnderUEPTI — TS 24.501
// §6.4.2.3: a UE MODIFICATION REQUEST carrying no requested QoS rules
// is accepted; the SMF sends a MODIFICATION COMMAND under T3591 that
// echoes the UE's PTI (§6.3.2.2) and re-authorizes the session AMBR.
func TestUEModificationRequest_Accepted_CommandsUnderUEPTI(t *testing.T) {
	r := newRig(t)
	r.seed(t, nil)

	req := &nas.PDUSessionModificationRequest{PDUSessionID: testPSI, PTI: uePTI}
	raw, err := req.Encode()
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	w := r.postUplinkN1(t, raw)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.amf.n1s) != 1 {
		t.Fatalf("N1 transfers = %d, want 1 (MODIFICATION COMMAND)", len(r.amf.n1s))
	}
	cmd := r.amf.n1s[0]
	if cmd[3] != nas.MessageTypePDUSessionModificationCommand {
		t.Fatalf("sent message type %#x, want MODIFICATION COMMAND", cmd[3])
	}
	if cmd[2] != uePTI {
		t.Fatalf("COMMAND PTI = %d, want %d (UE-allocated, TS 24.501 §6.3.2.2)", cmd[2], uePTI)
	}
	arm := lastArm(t, r.sched)
	if arm.op.ID != TimerT3591 || arm.op.OnFire.Type != EventT3591Expired {
		t.Fatalf("armed %+v, want T3591/EventT3591Expired", arm.op)
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != pendingModify || !bytes.Equal(smCtx.PendingN1, cmd) || smCtx.N1Retransmits != 0 {
		t.Fatalf("pending state = (%q, %d bytes, %d), want (MODIFY, sent cmd, 0)",
			smCtx.PendingProc, len(smCtx.PendingN1), smCtx.N1Retransmits)
	}

	// The UE closes the procedure — MODIFICATION COMPLETE stops T3591
	// (handler-level closure, TS 24.501 §6.3.2.3).
	complete := &nas.PDUSessionModificationComplete{PDUSessionID: testPSI, PTI: uePTI}
	craw, _ := complete.Encode()
	w2 := r.postUplinkN1(t, craw)
	if w2.Code != http.StatusOK {
		t.Fatalf("complete status = %d, want 200", w2.Code)
	}
	if len(r.sched.cancels) != 1 || r.sched.cancels[0].timerID != TimerT3591 {
		t.Fatalf("cancels = %v, want one T3591 cancel", r.sched.cancels)
	}
	if c := r.loadCtx(t); c.PendingProc != "" || len(c.PendingN1) != 0 {
		t.Fatalf("procedure not closed: pending %q", c.PendingProc)
	}
}

// TestUEModificationRequest_QoSChange_Rejected — TS 24.501 §6.4.2.4.1:
// a UE request that targets QoS rules / packet filters it did not
// create is rejected with 5GSM cause #44 "semantic errors in packet
// filter(s)". No T3591, session state untouched.
func TestUEModificationRequest_QoSChange_Rejected(t *testing.T) {
	r := newRig(t)
	r.seed(t, nil)

	// A Requested QoS rules IE (≥7 bytes per the codec) — the UE asks
	// to modify/delete packet filters. Contents are opaque to the SMF's
	// decline decision.
	req := &nas.PDUSessionModificationRequest{
		PDUSessionID:      testPSI,
		PTI:               uePTI,
		RequestedQoSRules: &nas.RequestedQoSRules{Value: []byte{1, 0, 4, 0b010 << 5, 0, 0, 0}},
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	w := r.postUplinkN1(t, raw)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.amf.n1s) != 1 {
		t.Fatalf("N1 transfers = %d, want 1 (MODIFICATION REJECT)", len(r.amf.n1s))
	}
	rej := r.amf.n1s[0]
	if rej[3] != nas.MessageTypePDUSessionModificationReject {
		t.Fatalf("sent message type %#x, want MODIFICATION REJECT", rej[3])
	}
	if rej[2] != uePTI {
		t.Fatalf("REJECT PTI = %d, want %d", rej[2], uePTI)
	}
	// 5GSM cause is the octet after EPD/PSI/PTI/msgType.
	if rej[4] != gsmCauseSemanticErrorInPacketFilters {
		t.Fatalf("REJECT cause = #%d, want #44 (TS 24.501 §6.4.2.4.1)", rej[4])
	}
	if len(r.sched.arms) != 0 {
		t.Fatalf("reject armed a timer: %v", r.sched.arms)
	}
	if c := r.loadCtx(t); c.PendingProc != "" {
		t.Fatalf("reject left pending proc %q", c.PendingProc)
	}
}

// TestUEModificationRequest_Malformed_Rejected — an undecodable 5GSM
// message (truncated below the mandatory header) is rejected. Note the
// message-type dispatch reads raw[3]; a body decode failure would map
// to #31, but a message too short to reach raw[3] is caught upstream by
// handleUplinkN1's length guard. This exercises the #31 path via a
// request whose truncated Requested-QoS-rules IE fails to decode.
func TestUEModificationRequest_Malformed_Rejected(t *testing.T) {
	r := newRig(t)
	r.seed(t, nil)

	// Hand-craft a MODIFICATION REQUEST whose Requested QoS rules IE
	// (IEI 122, TLV-E) claims a length that overruns the buffer.
	raw := []byte{
		0x2E, testPSI, uePTI, nas.MessageTypePDUSessionModificationRequest,
		122, 0x00, 0x20, // IEI + 16-bit length 32, but no content follows
	}
	w := r.postUplinkN1(t, raw)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.amf.n1s) != 1 || r.amf.n1s[0][3] != nas.MessageTypePDUSessionModificationReject {
		t.Fatalf("want one MODIFICATION REJECT, got %d transfers", len(r.amf.n1s))
	}
	if r.amf.n1s[0][4] != gsmCauseRequestRejectedUnspecified {
		t.Fatalf("REJECT cause = #%d, want #31", r.amf.n1s[0][4])
	}
}

// TestUEModificationRequest_Collision_Ignored — TS 24.501 §6.3.2.5 d)
// ii): a UE MODIFICATION REQUEST arriving while a network-requested
// MODIFICATION COMMAND is outstanding is ignored; the SMF proceeds with
// the network-requested procedure (no new command, no reject, the
// outstanding T3591 is untouched).
func TestUEModificationRequest_Collision_Ignored(t *testing.T) {
	r := newRig(t)
	pending := []byte{0x2E, testPSI, 0, nas.MessageTypePDUSessionModificationCommand, 0xAA}
	r.seed(t, func(c *SMContext) {
		c.PendingProc = pendingModify
		c.PendingN1 = pending
		c.N1Retransmits = 1
	})

	req := &nas.PDUSessionModificationRequest{PDUSessionID: testPSI, PTI: uePTI}
	raw, _ := req.Encode()
	w := r.postUplinkN1(t, raw)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if len(r.amf.n1s) != 0 {
		t.Fatalf("collision sent %d N1 transfers, want 0 (ignored)", len(r.amf.n1s))
	}
	if len(r.sched.arms) != 0 || len(r.sched.cancels) != 0 {
		t.Fatalf("collision touched timers: arms=%v cancels=%v", r.sched.arms, r.sched.cancels)
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != pendingModify || !bytes.Equal(smCtx.PendingN1, pending) || smCtx.N1Retransmits != 1 {
		t.Fatalf("collision disturbed the outstanding network command: %q/%d",
			smCtx.PendingProc, smCtx.N1Retransmits)
	}
}

// --- T3592: PDU SESSION RELEASE COMMAND (TS 24.501 §6.3.3) -------------------

// TestReleaseSmContext_DeletesWithoutN1OrT3592 pins the separate
// TS 29.502 §5.2.2.4.1 contract: Release SM Context tears resources
// and the SM context down without signalling towards the UE/5G-AN.
func TestReleaseSmContext_DeletesWithoutN1OrT3592(t *testing.T) {
	r := newRig(t)
	r.seed(t, nil)

	req := httptest.NewRequest(http.MethodPost, "/sm-contexts/"+testRef+"/release", nil)
	w := httptest.NewRecorder()
	Router(r.h).ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}
	if r.n4c.deletions != 1 || r.pcf.deletions != 1 || r.ip.releases != 1 {
		t.Fatalf("teardown = n4:%d pcf:%d ip:%d, want 1/1/1",
			r.n4c.deletions, r.pcf.deletions, r.ip.releases)
	}
	if len(r.amf.n1s) != 0 {
		t.Fatalf("Release SM Context sent %d N1 messages, want 0", len(r.amf.n1s))
	}
	if len(r.sched.arms) != 0 {
		t.Fatalf("Release SM Context armed timers: %v", r.sched.arms)
	}
	if _, err := r.h.load(context.Background(), testRef); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("SM context remains after release: %v", err)
	}

	// A retry sees the resource is already absent and cannot repeat
	// resource teardown.
	w2 := httptest.NewRecorder()
	Router(r.h).ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/sm-contexts/"+testRef+"/release", nil))
	if w2.Code != http.StatusNotFound || r.n4c.deletions != 1 {
		t.Fatalf("release retry: status %d, n4 deletions %d", w2.Code, r.n4c.deletions)
	}
}

// TestReleaseSmContext_CompletesResidualNetworkRelease covers a durable
// RELEASE marker left by a true network-requested procedure. Its N4,
// policy, IP and NSAC teardown preceded the marker; the release operation
// cancels T3592 and deletes the residual context without doing either
// teardown or UE signalling a second time.
func TestReleaseSmContext_CompletesResidualNetworkRelease(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) {
		c.PendingProc = pendingRelease
		c.PendingN1 = []byte{0x2E, testPSI, 0, nas.MessageTypePDUSessionReleaseCommand, 36}
		c.UpCnxState = "RELEASING"
	})

	w := httptest.NewRecorder()
	Router(r.h).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/sm-contexts/"+testRef+"/release", nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}
	if r.n4c.deletions != 0 || r.pcf.deletions != 0 || r.ip.releases != 0 {
		t.Fatalf("residual release repeated teardown = n4:%d pcf:%d ip:%d",
			r.n4c.deletions, r.pcf.deletions, r.ip.releases)
	}
	if len(r.amf.n1s) != 0 || len(r.sched.arms) != 0 {
		t.Fatalf("residual release signalled UE or armed timer: n1=%d arms=%d",
			len(r.amf.n1s), len(r.sched.arms))
	}
	if len(r.sched.cancels) != 1 || r.sched.cancels[0].timerID != TimerT3592 {
		t.Fatalf("cancels = %v, want one T3592 cancel", r.sched.cancels)
	}
	if _, err := r.h.load(context.Background(), testRef); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("residual SM context remains after release: %v", err)
	}
}

// TestReleaseComplete_CancelsT3592 — cancel-on-complete: the UE's PDU
// SESSION RELEASE COMPLETE stops T3592 and the session is considered
// released (TS 24.501 §6.3.3.3) — the residual record is dropped.
func TestReleaseComplete_CancelsT3592(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) {
		c.PendingProc = pendingRelease
		c.PendingN1 = []byte{0x2E, testPSI, 0, nas.MessageTypePDUSessionReleaseCommand, 36}
		c.UpCnxState = "RELEASING"
	})

	complete := &nas.PDUSessionReleaseComplete{PDUSessionID: testPSI, PTI: 0}
	raw, err := complete.Encode()
	if err != nil {
		t.Fatalf("encode complete: %v", err)
	}
	w := r.postUplinkN1(t, raw)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.sched.cancels) != 1 || r.sched.cancels[0].timerID != TimerT3592 {
		t.Fatalf("cancels = %v, want one T3592 cancel", r.sched.cancels)
	}
	if _, err := r.h.load(context.Background(), testRef); err == nil {
		t.Fatal("SM context record still present after RELEASE COMPLETE")
	}
}

// TestT3592_RetransmitThenLocalRelease — TS 24.501 §6.3.3.5 a): four
// retransmissions, then the fifth expiry performs a local release
// (drops the residual UDSF record).
func TestT3592_RetransmitThenLocalRelease(t *testing.T) {
	r := newRig(t)
	pending := []byte{0x2E, testPSI, 0, nas.MessageTypePDUSessionReleaseCommand, 36}
	r.seed(t, func(c *SMContext) {
		c.PendingProc = pendingRelease
		c.PendingN1 = pending
	})

	for i := 1; i <= timers.NASMaxRetransmit; i++ {
		r.fire(EventT3592Expired)
		if len(r.amf.n1s) != i {
			t.Fatalf("expiry %d: retransmissions = %d, want %d", i, len(r.amf.n1s), i)
		}
	}
	r.fire(EventT3592Expired)
	if len(r.amf.n1s) != timers.NASMaxRetransmit {
		t.Fatalf("fifth expiry resent (transfers = %d)", len(r.amf.n1s))
	}
	if _, err := r.h.load(context.Background(), testRef); err == nil {
		t.Fatal("SM context still present after fifth T3592 expiry — local release expected")
	}
}

// --- stale fires --------------------------------------------------------------

// TestStaleFire_Dropped — a timer fire for a released context, or one
// whose procedure already completed, must be a no-op (handlers must
// tolerate stale fires; the UDSF record is the source of truth).
func TestStaleFire_Dropped(t *testing.T) {
	r := newRig(t)

	// No record at all (released meanwhile).
	r.fire(EventT3591Expired)
	r.fire(EventT3592Expired)

	// Record exists but no pending procedure (completed meanwhile).
	r.seed(t, nil)
	r.fire(EventT3591Expired)
	r.fire(EventT3592Expired)

	// Pending RELEASE — a stale T3591 fire must not touch it.
	r.seed(t, func(c *SMContext) {
		c.PendingProc = pendingRelease
		c.PendingN1 = []byte{0x2E, testPSI, 0, nas.MessageTypePDUSessionReleaseCommand, 36}
	})
	r.fire(EventT3591Expired)

	if len(r.amf.n1s) != 0 || len(r.sched.arms) != 0 {
		t.Fatalf("stale fires acted: transfers=%d arms=%d", len(r.amf.n1s), len(r.sched.arms))
	}
	if got := r.loadCtx(t).N1Retransmits; got != 0 {
		t.Fatalf("stale fire bumped the counter to %d", got)
	}
}
