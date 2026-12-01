// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_conformance_test.go — wire-level conformance for the
// TS 29.244 behaviours the handler implements beyond the happy path:
// §8.2.65 stable Recovery Time Stamp + CP-restart detection, §8.2.25
// UP Function Features (FTUP), §7.5.3 Created PDR on CH=1 (incl. the
// dataplane TEID registration), §7.5.7.2 Usage Report on Deletion
// (TERMR), §8.2.50 QAURR, §7.2.2.3 duplicate detection, §7.2 Version
// Not Supported, and §7.4.6/§8.2.61 FQ-CSID Session Set Deletion.
package pfcp

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// qerCall records one AddQER / UpdateQER hook invocation.
type qerCall struct {
	imsi           string
	pduSessionID   uint8
	qerID          uint32
	qfi            uint8
	gateUL, gateDL uint8
	mbrUL, mbrDL   uint64
	gbrUL, gbrDL   uint64
}

// pdrCall records one AddPDR hook invocation.
type pdrCall struct {
	pdrID      uint16
	precedence uint32
	pdiSource  uint8
	qfi        uint8
	farID      uint32
	qerID      uint32
	sdf        string
}

// ambrCall records one SetSessionAMBR hook invocation.
type ambrCall struct {
	imsi         string
	pduSessionID uint8
	ul, dl       uint64
}

// farCall records one AddFAR hook invocation.
type farCall struct {
	farID    uint32
	action   uint8
	dstIface uint8
	teid     uint32
	peerAddr uint32
	ohcType  uint8
}

// recorderHook is a ManagerHook that records the calls the handler
// makes and serves fixed URR counters.
type recorderHook struct {
	mu              sync.Mutex
	createSessions  int
	registeredTEIDs []uint32
	teidDirections  []uint8 // direction passed to RegisterTEID, per call
	deletedSessions int
	addQERs         []qerCall
	updateQERs      []qerCall
	pdrQERIDs       []uint32  // qerID passed to AddPDR, per call
	addPDRs         []pdrCall // full AddPDR arguments, per call
	removedPDRs     []uint16
	removedQERs     []uint32
	removedFARs     []uint32
	sessionAMBRs    []ambrCall
	addFARs         []farCall
	snapshotSeq     map[uint32]uint32
}

// The recorder is a wire-observation test double, not a live dataplane.
// Transaction rollback against actual rule/meter/buffer state is exercised
// by the native transaction regression, not inferred from these captures.
func (h *recorderHook) ApplySessionModification(_ string, _ uint8, apply func() error) error {
	return apply()
}

func (r *recorderHook) CreateSession(string, uint8, string, uint8, uint32, uint32, uint8) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.createSessions++
	return nil
}
func (r *recorderHook) DeleteSession(string, uint8) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deletedSessions++
	return nil
}
func (r *recorderHook) CommitSession(string, uint8) error { return nil }
func (r *recorderHook) AddPDR(_ string, _ uint8, pdrID uint16, precedence uint32, pdiSource, qfi uint8, farID, qerID, _ uint32, sdf string, _, _, _ uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pdrQERIDs = append(r.pdrQERIDs, qerID)
	r.addPDRs = append(r.addPDRs, pdrCall{pdrID, precedence, pdiSource, qfi, farID, qerID, sdf})
	return nil
}
func (r *recorderHook) AddFAR(_ string, _ uint8, farID uint32, action, dstIface uint8, teid, peerAddr uint32, _ uint16, ohcType uint8) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addFARs = append(r.addFARs, farCall{farID, action, dstIface, teid, peerAddr, ohcType})
	return nil
}
func (r *recorderHook) AddQER(imsi string, pduSessionID uint8, qerID uint32, qfi, gateUL, gateDL uint8, mbrUL, mbrDL, gbrUL, gbrDL uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addQERs = append(r.addQERs, qerCall{imsi, pduSessionID, qerID, qfi, gateUL, gateDL, mbrUL, mbrDL, gbrUL, gbrDL})
	return nil
}
func (r *recorderHook) AddURR(string, uint8, uint32, uint8, uint32, uint32, uint64, uint64, uint32) error {
	return nil
}
func (r *recorderHook) UpdateFAR(string, uint8, uint32, uint32, uint32, uint16) error { return nil }
func (r *recorderHook) DeactivateDLFAR(string, uint8, uint32) error                   { return nil }
func (r *recorderHook) UpdatePDR(string, uint8, uint16, uint32, uint8, uint8, uint32, uint32, uint32, string, uint32, uint32, uint32) error {
	return nil
}
func (r *recorderHook) UpdateQER(imsi string, pduSessionID uint8, qerID uint32, qfi, gateUL, gateDL uint8, mbrUL, mbrDL, gbrUL, gbrDL uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateQERs = append(r.updateQERs, qerCall{imsi, pduSessionID, qerID, qfi, gateUL, gateDL, mbrUL, mbrDL, gbrUL, gbrDL})
	return nil
}
func (r *recorderHook) UpdateURR(string, uint8, uint32, uint8, uint32, uint32, uint64, uint64, uint32) error {
	return nil
}
func (r *recorderHook) RemovePDR(_ string, _ uint8, pdrID uint16) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removedPDRs = append(r.removedPDRs, pdrID)
	return nil
}
func (r *recorderHook) RemoveFAR(_ string, _ uint8, farID uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removedFARs = append(r.removedFARs, farID)
	return nil
}
func (r *recorderHook) RemoveQER(_ string, _ uint8, qerID uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removedQERs = append(r.removedQERs, qerID)
	return nil
}
func (r *recorderHook) RemoveURR(string, uint8, uint32) error { return nil }
func (r *recorderHook) SnapshotURR(_ string, _ uint8, urrID, trigger uint32,
	_ bool, nonNullOnly bool, _ bool) (URRSnapshot, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.snapshotSeq == nil {
		r.snapshotSeq = make(map[uint32]uint32)
	}
	seq := r.snapshotSeq[urrID]
	r.snapshotSeq[urrID] = seq + 1
	_ = nonNullOnly
	return URRSnapshot{
		URRID: urrID, Trigger: trigger, URSEQN: seq, MeasurementMethod: 0x02,
		VolUL: 1000, VolDL: 2000, PktUL: 10, PktDL: 20,
		StartUnixSec: 1_700_000_000, EndUnixSec: 1_700_000_001,
	}, true, nil
}
func (r *recorderHook) SetSessionAMBR(imsi string, pduSessionID uint8, ul, dl uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessionAMBRs = append(r.sessionAMBRs, ambrCall{imsi, pduSessionID, ul, dl})
	return nil
}
func (r *recorderHook) RegisterTEID(teid uint32, _ string, _ uint8, direction uint8) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registeredTEIDs = append(r.registeredTEIDs, teid)
	r.teidDirections = append(r.teidDirections, direction)
	return nil
}
func (r *recorderHook) RegisterUEIP(uint32, string, uint8) error { return nil }
func (r *recorderHook) UnregisterTEID(uint32) error              { return nil }
func (r *recorderHook) UnregisterUEIP(uint32) error              { return nil }
func (r *recorderHook) UnregisterSessionKeys(t []uint32, u []uint32) (int, error) {
	return len(t) + len(u), nil
}
func (r *recorderHook) URRStats(string, uint8, uint32) (uint64, uint64, uint64, uint64, error) {
	return 1000, 2000, 10, 20, nil
}

func (r *recorderHook) teids() []uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]uint32, len(r.registeredTEIDs))
	copy(out, r.registeredTEIDs)
	return out
}

func (r *recorderHook) teidDirs() []uint8 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]uint8, len(r.teidDirections))
	copy(out, r.teidDirections)
	return out
}

// rig stands up a UPF-side Transport+Handler and a CP-side Transport.
type rig struct {
	upf   *Transport
	h     *Handler
	cp    *Transport
	hook  *recorderHook
	upfAt *net.UDPAddr
}

func newRig(t *testing.T) *rig {
	t.Helper()
	upfT, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("upf transport: %v", err)
	}
	hook := &recorderHook{}
	h := NewHandler(upfT, hook)
	cpT, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("cp transport: %v", err)
	}
	cpT.SetT1(time.Second)
	t.Cleanup(func() { _ = upfT.Close(); _ = cpT.Close() })
	_, err = cpT.SendRequest(upfT.LocalAddr(), EncodedMessage{
		MsgType: genpfcp.MessageTypeAssociationSetupRequest,
		IEs: mustIEs(t, &genpfcp.AssociationSetupRequest{
			NodeID:            genpfcp.NodeID{Type: 0, IPv4: net.IPv4(127, 0, 0, 1).To4()},
			RecoveryTimeStamp: genpfcp.RecoveryTimeStamp{Value: 123},
		}),
	})
	if err != nil {
		t.Fatalf("association setup: %v", err)
	}
	return &rig{upf: upfT, h: h, cp: cpT, hook: hook, upfAt: upfT.LocalAddr()}
}

func mustIEs(t *testing.T, m interface{ Encode() ([]byte, error) }) []byte {
	t.Helper()
	ies, err := stripHeader(m)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return ies
}

// establish drives one §7.5.2 Establishment with a CH=1 uplink PDR +
// one URR and returns the decoded response.
func (r *rig) establish(t *testing.T, imsi string, cpSEID uint64, csid []byte) *genpfcp.SessionEstablishmentResponse {
	t.Helper()
	req := &genpfcp.SessionEstablishmentRequest{
		NodeID:  genpfcp.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1").To4()},
		CPFSEID: genpfcp.FSEID{SEID: cpSEID, IPv4: net.ParseIP("127.0.0.1").To4()},
		UserID:  &genpfcp.UserID{SUPI: imsi, NAI: "5"},
		CreatePDR: []genpfcp.CreatePDR{{
			PDRID:      genpfcp.PacketDetectionRuleID{Value: 1},
			Precedence: genpfcp.Precedence{Value: 255},
			PDI: genpfcp.PDI{
				SourceInterface: genpfcp.SourceInterface{Value: 0}, // Access (UL)
				FTEID:           &runtime.FTEID{CH: true},          // §8.2.3 CHOOSE — UP allocates
			},
			FARID: &genpfcp.FARID{Value: 1},
			URRID: []genpfcp.URRID{{Value: 7}},
		}},
		CreateFAR: []genpfcp.CreateFAR{{
			FARID:       genpfcp.FARID{Value: 1},
			ApplyAction: genpfcp.ApplyAction{FORW: 1},
		}},
		CreateURR: []genpfcp.CreateURR{{
			URRID:             genpfcp.URRID{Value: 7},
			MeasurementMethod: genpfcp.MeasurementMethod{VOLUM: 1},
			ReportingTriggers: genpfcp.ReportingTriggers{Flags: reportingTriggerPERIO},
			MeasurementPeriod: &genpfcp.MeasurementPeriod{Value: 60},
		}},
	}
	if csid != nil {
		req.FQCSID = []genpfcp.FQCSID{{Value: csid}}
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionEstablishmentRequest,
		SEID:    0,
		IEs:     mustIEs(t, req),
	})
	if err != nil {
		t.Fatalf("establishment request: %v", err)
	}
	var resp genpfcp.SessionEstablishmentResponse
	if err := resp.Decode(raw); err != nil {
		t.Fatalf("establishment response decode: %v", err)
	}
	if resp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("establishment cause=%d, want %d", resp.Cause.Value, CauseRequestAccepted)
	}
	return &resp
}

func TestPFCP_CreatedPDR_UPAllocatedFTEID(t *testing.T) {
	r := newRig(t)
	resp := r.establish(t, "imsi-001010000000101", 0x1001, nil)

	if len(resp.CreatedPDR) != 1 {
		t.Fatalf("CreatedPDR count=%d, want 1 (§7.5.3)", len(resp.CreatedPDR))
	}
	created := resp.CreatedPDR[0]
	if created.PDRID.Value != 1 {
		t.Fatalf("CreatedPDR PDR-ID=%d, want 1", created.PDRID.Value)
	}
	if created.FTEID == nil || created.FTEID.TEID == 0 {
		t.Fatalf("CreatedPDR F-TEID missing or zero: %+v", created.FTEID)
	}
	// The allocated TEID must ALSO be the dataplane UL demux key.
	teids := r.hook.teids()
	if len(teids) != 1 || teids[0] != created.FTEID.TEID {
		t.Fatalf("dataplane registered TEIDs %v, want [%d] (allocation must install the demux key)",
			teids, created.FTEID.TEID)
	}
	if resp.UPFSEID == nil || resp.UPFSEID.SEID == 0 {
		t.Fatal("UP-F-SEID missing")
	}
}

func TestPFCP_DeletionResponse_FinalUsageReport(t *testing.T) {
	r := newRig(t)
	resp := r.establish(t, "imsi-001010000000102", 0x1002, nil)

	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionDeletionRequest,
		SEID:    resp.UPFSEID.SEID,
		IEs:     mustIEs(t, &genpfcp.SessionDeletionRequest{}),
	})
	if err != nil {
		t.Fatalf("deletion request: %v", err)
	}
	var del genpfcp.SessionDeletionResponse
	if err := del.Decode(raw); err != nil {
		t.Fatalf("deletion response decode: %v", err)
	}
	if del.Cause.Value != CauseRequestAccepted {
		t.Fatalf("deletion cause=%d, want accepted", del.Cause.Value)
	}
	if len(del.UsageReport) != 1 {
		t.Fatalf("deletion UsageReport count=%d, want 1 (§7.5.7.2)", len(del.UsageReport))
	}
	ur := del.UsageReport[0]
	if ur.URRID.Value != 7 {
		t.Fatalf("UsageReport URR-ID=%d, want 7", ur.URRID.Value)
	}
	if ur.UsageReportTrigger.Flags&0x000800 == 0 {
		t.Fatalf("UsageReportTrigger=%#x, want TERMR (octet 6 bit 4)", ur.UsageReportTrigger.Flags)
	}
	if ur.VolumeMeasurement == nil {
		t.Fatal("VolumeMeasurement missing from final usage report")
	}
	if len(ur.URSEQN.Value) != 4 || binary.BigEndian.Uint32(ur.URSEQN.Value) != 0 {
		t.Fatalf("UR-SEQN=%x, want first report sequence 0", ur.URSEQN.Value)
	}
	if ur.StartTime == nil || ur.EndTime == nil {
		t.Fatal("Start Time/End Time missing from TERMR report")
	}
}

func TestPFCP_QAURR_ReportsAllURRs(t *testing.T) {
	r := newRig(t)
	resp := r.establish(t, "imsi-001010000000103", 0x1003, nil)

	mod := &genpfcp.SessionModificationRequest{
		PFCPSMReqFlags:    &genpfcp.PFCPSMReqFlags{Value: []byte{0x04}}, // QAURR — §8.2.50 octet 5 bit 3
		QueryURRReference: &genpfcp.QueryURRReference{Value: []byte{0, 0, 0, 9}},
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    resp.UPFSEID.SEID,
		IEs:     mustIEs(t, mod),
	})
	if err != nil {
		t.Fatalf("modification request: %v", err)
	}
	var modResp genpfcp.SessionModificationResponse
	if err := modResp.Decode(raw); err != nil {
		t.Fatalf("modification response decode: %v", err)
	}
	if len(modResp.UsageReport) != 1 {
		t.Fatalf("QAURR UsageReport count=%d, want 1 (all provisioned URRs)", len(modResp.UsageReport))
	}
	if modResp.UsageReport[0].UsageReportTrigger.Flags&0x800000 == 0 {
		t.Fatalf("UsageReportTrigger=%#x, want IMMER (octet 5 bit 8)",
			modResp.UsageReport[0].UsageReportTrigger.Flags)
	}
	first := modResp.UsageReport[0]
	if len(first.URSEQN.Value) != 4 || binary.BigEndian.Uint32(first.URSEQN.Value) != 0 {
		t.Fatalf("first query UR-SEQN=%x, want 0", first.URSEQN.Value)
	}
	if first.StartTime == nil || first.EndTime == nil || first.QueryURRReference == nil ||
		binary.BigEndian.Uint32(first.QueryURRReference.Value) != 9 {
		t.Fatalf("query report missing time/reference fields: %+v", first)
	}

	raw, err = r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    resp.UPFSEID.SEID,
		IEs:     mustIEs(t, mod),
	})
	if err != nil {
		t.Fatalf("second modification request: %v", err)
	}
	var second genpfcp.SessionModificationResponse
	if err := second.Decode(raw); err != nil {
		t.Fatalf("second modification response decode: %v", err)
	}
	if len(second.UsageReport) != 1 || binary.BigEndian.Uint32(second.UsageReport[0].URSEQN.Value) != 1 {
		t.Fatalf("second query did not advance UR-SEQN: %+v", second.UsageReport)
	}
}

func TestPFCP_RemoveURR_ReturnsTERMRBeforeDeactivation(t *testing.T) {
	r := newRig(t)
	est := r.establish(t, "imsi-001010000000104", 0x1004, nil)
	req := &genpfcp.SessionModificationRequest{
		RemoveURR: []genpfcp.RemoveURR{{URRID: genpfcp.URRID{Value: 7}}},
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    est.UPFSEID.SEID,
		IEs:     mustIEs(t, req),
	})
	if err != nil {
		t.Fatal(err)
	}
	var resp genpfcp.SessionModificationResponse
	if err := resp.Decode(raw); err != nil {
		t.Fatal(err)
	}
	if resp.Cause.Value != CauseRequestAccepted || len(resp.UsageReport) != 1 ||
		resp.UsageReport[0].UsageReportTrigger.Flags != usageTriggerTERMR {
		t.Fatalf("Remove URR response missing TERMR report: %+v", resp)
	}
}

func TestPFCP_RemoveLastPDR_ReportsAndKeepsURR(t *testing.T) {
	r := newRig(t)
	est := r.establish(t, "imsi-001010000000105", 0x1005, nil)
	req := &genpfcp.SessionModificationRequest{
		RemovePDR: []genpfcp.RemovePDR{{PDRID: genpfcp.PacketDetectionRuleID{Value: 1}}},
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    est.UPFSEID.SEID,
		IEs:     mustIEs(t, req),
	})
	if err != nil {
		t.Fatal(err)
	}
	var resp genpfcp.SessionModificationResponse
	if err := resp.Decode(raw); err != nil {
		t.Fatal(err)
	}
	if resp.Cause.Value != CauseRequestAccepted || len(resp.UsageReport) != 1 ||
		resp.UsageReport[0].UsageReportTrigger.Flags != usageTriggerTERMR {
		t.Fatalf("Remove last PDR response missing TERMR report: %+v", resp)
	}
	r.h.mu.Lock()
	sess := r.h.sessions[est.UPFSEID.SEID]
	_, urrStillProvisioned := sess.urrRules[7]
	r.h.mu.Unlock()
	if !urrStillProvisioned {
		t.Fatal("last-PDR removal deleted the URR; §5.2.2.3.1 requires it to be kept")
	}
}

func TestPFCP_AssociationSetup_FeaturesAndRecoveryTS(t *testing.T) {
	r := newRig(t)
	setup := func(cpRTS uint32) *genpfcp.AssociationSetupResponse {
		req := &genpfcp.AssociationSetupRequest{
			NodeID:            genpfcp.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1").To4()},
			RecoveryTimeStamp: genpfcp.RecoveryTimeStamp{Value: cpRTS},
		}
		raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
			MsgType: genpfcp.MessageTypeAssociationSetupRequest,
			IEs:     mustIEs(t, req),
		})
		if err != nil {
			t.Fatalf("association setup: %v", err)
		}
		var resp genpfcp.AssociationSetupResponse
		if err := resp.Decode(raw); err != nil {
			t.Fatalf("association setup response decode: %v", err)
		}
		return &resp
	}

	first := setup(100)
	if first.UPFunctionFeatures == nil || len(first.UPFunctionFeatures.Value) < 1 ||
		first.UPFunctionFeatures.Value[0]&0x10 == 0 {
		t.Fatalf("UP Function Features missing FTUP (§8.2.25 octet 5 bit 5): %+v", first.UPFunctionFeatures)
	}
	if first.RecoveryTimeStamp.Value != r.h.recoveryTS {
		t.Fatalf("association RTS=%d, want handler process-start %d", first.RecoveryTimeStamp.Value, r.h.recoveryTS)
	}

	// Stable across messages: heartbeat answers the SAME value.
	hb, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeHeartbeatRequest,
		IEs: mustIEs(t, &genpfcp.HeartbeatRequest{
			RecoveryTimeStamp: genpfcp.RecoveryTimeStamp{Value: 100},
		}),
	})
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	var hbResp genpfcp.HeartbeatResponse
	if err := hbResp.Decode(hb); err != nil {
		t.Fatalf("heartbeat response decode: %v", err)
	}
	if hbResp.RecoveryTimeStamp.Value != first.RecoveryTimeStamp.Value {
		t.Fatalf("heartbeat RTS=%d != association RTS=%d — must be process-stable (§8.2.65)",
			hbResp.RecoveryTimeStamp.Value, first.RecoveryTimeStamp.Value)
	}

	// CP restart: a session established under RTS=100 is torn down
	// when the peer re-associates with RTS=200.
	est := r.establish(t, "imsi-001010000000104", 0x1004, nil)
	_ = setup(200)
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionDeletionRequest,
		SEID:    est.UPFSEID.SEID,
		IEs:     mustIEs(t, &genpfcp.SessionDeletionRequest{}),
	})
	if err != nil {
		t.Fatalf("post-restart deletion: %v", err)
	}
	var del genpfcp.SessionDeletionResponse
	if err := del.Decode(raw); err != nil {
		t.Fatalf("deletion response decode: %v", err)
	}
	if del.Cause.Value != CauseSessionContextNotFound {
		t.Fatalf("deletion after CP restart: cause=%d, want %d (session must have been torn down)",
			del.Cause.Value, CauseSessionContextNotFound)
	}
}

func TestPFCP_SessionSetDeletion_ByFQCSID(t *testing.T) {
	r := newRig(t)
	csid := []byte{0x00, 127, 0, 0, 1, 0x00, 0x2A} // v4 node + CSID 42
	est := r.establish(t, "imsi-001010000000105", 0x1005, csid)

	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionSetDeletionRequest,
		IEs: mustIEs(t, &genpfcp.SessionSetDeletionRequest{
			NodeID: genpfcp.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1").To4()},
			FQCSID: []genpfcp.FQCSID{{Value: csid}},
		}),
	})
	if err != nil {
		t.Fatalf("session set deletion: %v", err)
	}
	var ssd genpfcp.SessionSetDeletionResponse
	if err := ssd.Decode(raw); err != nil {
		t.Fatalf("session set deletion response decode: %v", err)
	}
	if ssd.Cause.Value != CauseRequestAccepted {
		t.Fatalf("session set deletion cause=%d, want accepted", ssd.Cause.Value)
	}
	// The CSID-matched session must be gone.
	raw, err = r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionDeletionRequest,
		SEID:    est.UPFSEID.SEID,
		IEs:     mustIEs(t, &genpfcp.SessionDeletionRequest{}),
	})
	if err != nil {
		t.Fatalf("post-set-deletion delete: %v", err)
	}
	var del genpfcp.SessionDeletionResponse
	if err := del.Decode(raw); err != nil {
		t.Fatalf("deletion response decode: %v", err)
	}
	if del.Cause.Value != CauseSessionContextNotFound {
		t.Fatalf("cause=%d, want %d — FQ-CSID match must have released the session (§7.4.6/§8.2.61)",
			del.Cause.Value, CauseSessionContextNotFound)
	}
}

func TestPFCP_DuplicateRequestDetection(t *testing.T) {
	r := newRig(t)

	// Craft one Establishment PDU by hand so the SAME sequence number
	// can be sent twice (§7.6.2 retransmission shape).
	req := &genpfcp.SessionEstablishmentRequest{
		NodeID:  genpfcp.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1").To4()},
		CPFSEID: genpfcp.FSEID{SEID: 0x2001, IPv4: net.ParseIP("127.0.0.1").To4()},
		UserID:  &genpfcp.UserID{SUPI: "imsi-001010000000106", NAI: "5"},
		CreatePDR: []genpfcp.CreatePDR{{
			PDRID:      genpfcp.PacketDetectionRuleID{Value: 1},
			Precedence: genpfcp.Precedence{Value: 10},
			PDI:        genpfcp.PDI{SourceInterface: genpfcp.SourceInterface{Value: 0}},
			FARID:      &genpfcp.FARID{Value: 1},
		}},
		CreateFAR: []genpfcp.CreateFAR{{FARID: genpfcp.FARID{Value: 1}, ApplyAction: genpfcp.ApplyAction{DROP: 1}}},
	}
	ies := mustIEs(t, req)
	hdr := &runtime.Header{
		Version:        1,
		HasSEID:        true,
		SEID:           0,
		MessageType:    genpfcp.MessageTypeSessionEstablishmentRequest,
		SequenceNumber: 0x00ABCD,
	}
	hdr.Length = uint16(hdr.HeaderSize() - 4 + len(ies))
	pdu := append(hdr.Encode(), ies...)

	conn, err := net.DialUDP("udp", nil, r.upfAt)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	readResp := func() []byte {
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return append([]byte(nil), buf[:n]...)
	}

	if _, err := conn.Write(pdu); err != nil {
		t.Fatalf("send #1: %v", err)
	}
	resp1 := readResp()
	if _, err := conn.Write(pdu); err != nil {
		t.Fatalf("send #2: %v", err)
	}
	resp2 := readResp()

	if string(resp1) != string(resp2) {
		t.Fatal("duplicate request produced a different response — §7.2.2.3 wants the cached bytes re-sent")
	}
	if got := r.hook.createSessions; got != 1 {
		t.Fatalf("handler ran %d times for a duplicated request, want 1 (§7.2.2.3)", got)
	}
}

func TestPFCP_VersionNotSupported(t *testing.T) {
	r := newRig(t)

	// Version=2 basic header (no SEID), Association Setup Request
	// type, seq 0x000102.
	raw := []byte{
		2 << 5, // version 2, no flags
		genpfcp.MessageTypeAssociationSetupRequest,
		0x00, 0x04, // length: 4 octets after the first 4
		0x00, 0x01, 0x02, // sequence number
		0x00, // spare
	}
	conn, err := net.DialUDP("udp", nil, r.upfAt)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(raw); err != nil {
		t.Fatalf("send: %v", err)
	}
	buf := make([]byte, 256)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("no reply to unsupported version: %v", err)
	}
	hdr, _, err := runtime.ParseHeader(buf[:n])
	if err != nil {
		t.Fatalf("reply header: %v", err)
	}
	if hdr.MessageType != genpfcp.MessageTypeVersionNotSupportedResponse {
		t.Fatalf("reply type=%d, want %d (PFCP Version Not Supported Response, §7.2)",
			hdr.MessageType, genpfcp.MessageTypeVersionNotSupportedResponse)
	}
	if hdr.SequenceNumber != 0x000102 {
		t.Fatalf("reply seq=%#x, want 0x000102 (echoed)", hdr.SequenceNumber)
	}
}
