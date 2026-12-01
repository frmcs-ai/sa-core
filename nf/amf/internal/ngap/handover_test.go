// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// handover_test.go — handler-level tests for the NGAP side of N2
// handover (TS 38.413 §8.4): real wire PDUs in and out of
// Server.dispatch, with the gmm surface faked (state transitions have
// their own pure-handler suite in internal/gmm/handover_test.go) and
// the UDSF gNB store faked. Every outbound message is decoded back
// from the captured wire bytes and pinned IE-by-IE.
package ngap

import (
	"bytes"
	"context"
	"testing"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

const (
	hoAMFID       = int64(0x42)
	hoSourceRanID = int64(7)
	hoTargetRanID = int64(9001)
	hoSourceHex   = "aabbcc00"
	hoTargetHex   = "ddeeff00"
	hoPSI         = 5
)

// hoConn is a capConn with a configurable peer address so source and
// target associations are distinguishable.
type hoConn struct {
	capConn
	addr string
}

func (c *hoConn) RemoteAddr() string { return c.addr }

func (c *hoConn) lastEnvelope(t *testing.T) *wire.Envelope {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sent) == 0 {
		t.Fatalf("no PDU sent to %s", c.addr)
	}
	env, err := wire.Decode(c.sent[len(c.sent)-1])
	if err != nil {
		t.Fatalf("decode envelope from %s: %v", c.addr, err)
	}
	return env
}

func (c *hoConn) sentCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sent)
}

// fakeGnbStore implements gnbGetter over a fixed set of known gNBs.
type fakeGnbStore struct{ known map[string]bool }

func (f *fakeGnbStore) Get(_ context.Context, hex string) (*GnbContext, error) {
	if f.known[hex] {
		return &GnbContext{GlobalGnbIDHex: hex}, nil
	}
	return nil, state.ErrNotFound
}

// fakeHODispatcher scripts the gmm handover surface.
type fakeHODispatcher struct {
	requiredResult *gmm.HandoverRequiredResult
	requiredErr    error
	peer           *gmm.HandoverPeerInfo

	gotRequired struct {
		amfID, ranID      int64
		sourceHex, target string
		container         []byte
		psis              []int
	}
	gotAck struct {
		amfID, targetRanID int64
		targetHex          string
		admitted           []gmm.HOAdmittedSession
	}
	failureCalled, notifyCalled, cancelCalled, releasedCalled bool
}

func (f *fakeHODispatcher) DispatchHandoverRequired(_ context.Context, amfID, ranID int64, sourceHex, targetHex string, container []byte, psis []int) (*gmm.HandoverRequiredResult, error) {
	f.gotRequired.amfID, f.gotRequired.ranID = amfID, ranID
	f.gotRequired.sourceHex, f.gotRequired.target = sourceHex, targetHex
	f.gotRequired.container, f.gotRequired.psis = container, psis
	return f.requiredResult, f.requiredErr
}
func (f *fakeHODispatcher) DispatchHandoverRequestAck(_ context.Context, amfID, targetRanID int64, targetHex string, admitted []gmm.HOAdmittedSession) (*gmm.HandoverPeerInfo, error) {
	f.gotAck.amfID, f.gotAck.targetRanID = amfID, targetRanID
	f.gotAck.targetHex, f.gotAck.admitted = targetHex, admitted
	return f.peer, nil
}
func (f *fakeHODispatcher) DispatchHandoverFailure(_ context.Context, _ int64) (*gmm.HandoverPeerInfo, error) {
	f.failureCalled = true
	return f.peer, nil
}
func (f *fakeHODispatcher) DispatchHandoverNotify(_ context.Context, _, _ int64, _ string) (*gmm.HandoverPeerInfo, error) {
	f.notifyCalled = true
	return f.peer, nil
}
func (f *fakeHODispatcher) DispatchHandoverCancel(_ context.Context, _, _ int64, _ string) (*gmm.HandoverPeerInfo, error) {
	f.cancelCalled = true
	return f.peer, nil
}
func (f *fakeHODispatcher) DispatchHandoverSourceReleased(_ context.Context, _ int64) error {
	f.releasedCalled = true
	return nil
}
func (f *fakeHODispatcher) LookupHandoverRelay(_ context.Context, _ int64) (*gmm.HandoverPeerInfo, error) {
	return f.peer, nil
}

// hoTestRig wires a Server with source + target associations and the
// fakes.
type hoTestRig struct {
	s              *Server
	source, target *hoConn
	disp           *fakeHODispatcher
}

func newHOTestRig(t *testing.T) *hoTestRig {
	t.Helper()
	s := newTestServer()
	s.identity = AMFIdentity{
		AMFName: "test-amf",
		ServedGUAMIs: []ServedGUAMI{{
			PLMN: []byte{0x02, 0xF8, 0x39}, AMFRegionID: 0xC0, AMFSetID: 1, AMFPointer: 0,
		}},
	}
	source := &hoConn{addr: "source-gnb:1"}
	target := &hoConn{addr: "target-gnb:1"}
	s.rememberGnb(source.addr, hoSourceHex)
	s.rememberGnb(target.addr, hoTargetHex)
	s.rememberGnbConn(source, 1, &GnbContext{GlobalGnbIDHex: hoSourceHex})
	s.rememberGnbConn(target, 2, &GnbContext{GlobalGnbIDHex: hoTargetHex})
	s.gnbGet = &fakeGnbStore{known: map[string]bool{hoSourceHex: true, hoTargetHex: true}}

	disp := &fakeHODispatcher{
		requiredResult: &gmm.HandoverRequiredResult{
			UEAggregateMaximumBitRateUL: 100_000_000,
			UEAggregateMaximumBitRateDL: 500_000_000,
			NCC:                         1,
			NH:                          bytes.Repeat([]byte{0x5a}, 32),
			Sessions: []gmm.HOSessionInfo{{
				PDUSessionID: hoPSI, SST: 1, SD: []byte{0x01, 0x02, 0x03},
				Transfer: []byte{0xa1, 0xa2, 0xa3},
			}},
			IntAlgID: 2, EncAlgID: 1,
		},
		peer: &gmm.HandoverPeerInfo{
			Phase:             gmm.HOPhaseExecuting,
			SourceGnbIDHex:    hoSourceHex,
			SourceRANUENGAPID: hoSourceRanID,
			TargetGnbIDHex:    hoTargetHex,
			TargetRANUENGAPID: hoTargetRanID,
		},
	}
	s.hoDisp = disp
	return &hoTestRig{s: s, source: source, target: target, disp: disp}
}

// --- inbound PDU builders (what the gNBs would send) ---

func targetIDFor(gnbID []byte) *genngap.TargetID {
	return &genngap.TargetID{
		Present: genngap.TargetIDPresentTargetRANNodeID,
		TargetRANNodeID: &genngap.TargetRANNodeID{
			GlobalRANNodeID: genngap.GlobalRANNodeID{
				Present: genngap.GlobalRANNodeIDPresentGlobalGNBID,
				GlobalGNBID: &genngap.GlobalGNBID{
					PLMNIdentity: genngap.PLMNIdentity([]byte{0x02, 0xF8, 0x39}),
					GNBID: genngap.GNBID{
						Present: genngap.GNBIDPresentGNBID,
						GNBID:   &asnruntime.BitString{Bytes: gnbID, BitLength: uint64(len(gnbID) * 8)},
					},
				},
			},
			SelectedTAI: genngap.TAI{
				PLMNIdentity: genngap.PLMNIdentity([]byte{0x02, 0xF8, 0x39}),
				TAC:          genngap.TAC([]byte{0x00, 0x00, 0x01}),
			},
		},
	}
}

func encodeHandoverRequiredPDU(t *testing.T, targetGnbID []byte) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(hoAMFID)
	ranUeID := genngap.RANUENGAPID(hoSourceRanID)
	hoType := genngap.HandoverTypeIntra5gs
	cause := causeRadioNetwork(genngap.CauseRadioNetworkHandoverDesirableForRadioReason)
	reqTransfer, err := (&genngap.HandoverRequiredTransfer{}).MarshalAPER()
	if err != nil {
		t.Fatalf("marshal HandoverRequiredTransfer: %v", err)
	}
	psiList := genngap.PDUSessionResourceListHORqd{{
		PDUSessionID: genngap.PDUSessionID(hoPSI), HandoverRequiredTransfer: reqTransfer,
	}}
	s2t := genngap.SourceToTargetTransparentContainer([]byte{0xc0, 0xc1})
	msg := &genngap.HandoverRequired{ProtocolIEs: []genngap.HandoverRequiredIEsEntry{
		{Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverRequiredIEsValue{Present: genngap.HandoverRequiredIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverRequiredIEsValue{Present: genngap.HandoverRequiredIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdHandoverType), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverRequiredIEsValue{Present: genngap.HandoverRequiredIEsValuePresentHandoverType, HandoverType: &hoType}},
		{Id: genngap.ProtocolIEID(genngap.IdCause), Criticality: genngap.CriticalityIgnore,
			Value: genngap.HandoverRequiredIEsValue{Present: genngap.HandoverRequiredIEsValuePresentCause, Cause: cause}},
		{Id: genngap.ProtocolIEID(genngap.IdTargetID), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverRequiredIEsValue{Present: genngap.HandoverRequiredIEsValuePresentTargetID, TargetID: targetIDFor(targetGnbID)}},
		{Id: genngap.ProtocolIEID(genngap.IdPDUSessionResourceListHORqd), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverRequiredIEsValue{Present: genngap.HandoverRequiredIEsValuePresentPDUSessionResourceListHORqd, PDUSessionResourceListHORqd: &psiList}},
		{Id: genngap.ProtocolIEID(genngap.IdSourceToTargetTransparentContainer), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverRequiredIEsValue{Present: genngap.HandoverRequiredIEsValuePresentSourceToTargetTransparentContainer, SourceToTargetTransparentContainer: &s2t}},
	}}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal HandoverRequired: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.InitiatingMessage, ProcedureCode: procCodeHandoverPreparation,
		Criticality: wire.CriticalityReject, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

// ackTransfer builds a target-side Handover Request Acknowledge
// Transfer (TS 38.413 §9.3.4.11) with the target's DL GTP tunnel.
func ackTransfer(t *testing.T) []byte {
	t.Helper()
	blob, err := (&genngap.HandoverRequestAcknowledgeTransfer{
		DLNGUUPTNLInformation: genngap.UPTransportLayerInformation{
			Present: genngap.UPTransportLayerInformationPresentGTPTunnel,
			GTPTunnel: &genngap.GTPTunnel{
				TransportLayerAddress: genngap.TransportLayerAddress{Bytes: []byte{10, 0, 0, 2}, BitLength: 32},
				GTPTEID:               genngap.GTPTEID([]byte{0x00, 0x00, 0x00, 0x99}),
			},
		},
		QosFlowSetupResponseList: genngap.QosFlowListWithDataForwarding{
			{QosFlowIdentifier: genngap.QosFlowIdentifier(1)},
		},
	}).MarshalAPER()
	if err != nil {
		t.Fatalf("marshal ack transfer: %v", err)
	}
	return blob
}

func encodeHandoverRequestAckPDU(t *testing.T) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(hoAMFID)
	ranUeID := genngap.RANUENGAPID(hoTargetRanID)
	admitted := genngap.PDUSessionResourceAdmittedList{{
		PDUSessionID: genngap.PDUSessionID(hoPSI), HandoverRequestAcknowledgeTransfer: ackTransfer(t),
	}}
	t2s := genngap.TargetToSourceTransparentContainer([]byte{0xe0, 0xe1})
	msg := &genngap.HandoverRequestAcknowledge{ProtocolIEs: []genngap.HandoverRequestAcknowledgeIEsEntry{
		{Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityIgnore,
			Value: genngap.HandoverRequestAcknowledgeIEsValue{Present: genngap.HandoverRequestAcknowledgeIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityIgnore,
			Value: genngap.HandoverRequestAcknowledgeIEsValue{Present: genngap.HandoverRequestAcknowledgeIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdPDUSessionResourceAdmittedList), Criticality: genngap.CriticalityIgnore,
			Value: genngap.HandoverRequestAcknowledgeIEsValue{Present: genngap.HandoverRequestAcknowledgeIEsValuePresentPDUSessionResourceAdmittedList, PDUSessionResourceAdmittedList: &admitted}},
		{Id: genngap.ProtocolIEID(genngap.IdTargetToSourceTransparentContainer), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverRequestAcknowledgeIEsValue{Present: genngap.HandoverRequestAcknowledgeIEsValuePresentTargetToSourceTransparentContainer, TargetToSourceTransparentContainer: &t2s}},
	}}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal HandoverRequestAcknowledge: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.SuccessfulOutcome, ProcedureCode: procCodeHandoverResourceAllocation,
		Criticality: wire.CriticalityReject, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

func encodeHandoverNotifyPDU(t *testing.T) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(hoAMFID)
	ranUeID := genngap.RANUENGAPID(hoTargetRanID)
	msg := &genngap.HandoverNotify{ProtocolIEs: []genngap.HandoverNotifyIEsEntry{
		{Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverNotifyIEsValue{Present: genngap.HandoverNotifyIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverNotifyIEsValue{Present: genngap.HandoverNotifyIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID}},
	}}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal HandoverNotify: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.InitiatingMessage, ProcedureCode: procCodeHandoverNotification,
		Criticality: wire.CriticalityIgnore, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

func encodeReleaseCompletePDU(t *testing.T) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(hoAMFID)
	ranUeID := genngap.RANUENGAPID(hoSourceRanID)
	msg := &genngap.UEContextReleaseComplete{ProtocolIEs: []genngap.UEContextReleaseCompleteIEsEntry{
		{Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityIgnore,
			Value: genngap.UEContextReleaseCompleteIEsValue{Present: genngap.UEContextReleaseCompleteIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityIgnore,
			Value: genngap.UEContextReleaseCompleteIEsValue{Present: genngap.UEContextReleaseCompleteIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID}},
	}}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal UEContextReleaseComplete: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.SuccessfulOutcome, ProcedureCode: procCodeUEContextRelease,
		Criticality: wire.CriticalityReject, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

func encodeHandoverCancelPDU(t *testing.T) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(hoAMFID)
	ranUeID := genngap.RANUENGAPID(hoSourceRanID)
	msg := &genngap.HandoverCancel{ProtocolIEs: []genngap.HandoverCancelIEsEntry{
		{Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverCancelIEsValue{Present: genngap.HandoverCancelIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.HandoverCancelIEsValue{Present: genngap.HandoverCancelIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdCause), Criticality: genngap.CriticalityIgnore,
			Value: genngap.HandoverCancelIEsValue{Present: genngap.HandoverCancelIEsValuePresentCause,
				Cause: causeRadioNetwork(genngap.CauseRadioNetworkHandoverCancelled)}},
	}}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal HandoverCancel: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.InitiatingMessage, ProcedureCode: procCodeHandoverCancel,
		Criticality: wire.CriticalityReject, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

// --- tests ---

// TestHandover_HappyPath_WirePins drives the full flow through
// Server.dispatch — Required → Request → Ack → Command → RAN status
// relay → Notify → source release → release complete — and pins every
// outbound PDU by decoding the captured wire bytes.
func TestHandover_HappyPath_WirePins(t *testing.T) {
	rig := newHOTestRig(t)
	ctx := context.Background()

	// Step 1 — HANDOVER REQUIRED from the source.
	rig.s.dispatch(ctx, rig.source, encodeHandoverRequiredPDU(t, []byte{0xdd, 0xee, 0xff, 0x00}), 1)

	if rig.disp.gotRequired.amfID != hoAMFID || rig.disp.gotRequired.ranID != hoSourceRanID {
		t.Fatalf("dispatch got IDs %d/%d", rig.disp.gotRequired.amfID, rig.disp.gotRequired.ranID)
	}
	if rig.disp.gotRequired.sourceHex != hoSourceHex || rig.disp.gotRequired.target != hoTargetHex {
		t.Fatalf("dispatch got gNBs %s→%s", rig.disp.gotRequired.sourceHex, rig.disp.gotRequired.target)
	}
	if !bytes.Equal(rig.disp.gotRequired.container, []byte{0xc0, 0xc1}) {
		t.Fatalf("container = % x", rig.disp.gotRequired.container)
	}
	if len(rig.disp.gotRequired.psis) != 1 || rig.disp.gotRequired.psis[0] != hoPSI {
		t.Fatalf("psis = %v", rig.disp.gotRequired.psis)
	}

	// The target got the HANDOVER REQUEST (§9.2.3.4) — decode + pin.
	env := rig.target.lastEnvelope(t)
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != procCodeHandoverResourceAllocation {
		t.Fatalf("target got %s code %d", env.Type, env.ProcedureCode)
	}
	var hoReq genngap.HandoverRequest
	if err := hoReq.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode HandoverRequest: %v", err)
	}
	var (
		gotAMFID  int64
		gotNCC    = int64(-1)
		gotNH     []byte
		gotList   *genngap.PDUSessionResourceSetupListHOReq
		gotS2T    []byte
		gotGUAMI  *genngap.GUAMI
		gotHoType *genngap.HandoverType
		gotCaps   *genngap.UESecurityCapabilities
	)
	for i := range hoReq.ProtocolIEs {
		ie := &hoReq.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			gotAMFID = int64(*ie.Value.AMFUENGAPID)
		case int64(genngap.IdSecurityContext):
			gotNCC = int64(ie.Value.SecurityContext.NextHopChainingCount)
			gotNH = ie.Value.SecurityContext.NextHopNH.Bytes
		case int64(genngap.IdPDUSessionResourceSetupListHOReq):
			gotList = ie.Value.PDUSessionResourceSetupListHOReq
		case int64(genngap.IdSourceToTargetTransparentContainer):
			gotS2T = []byte(*ie.Value.SourceToTargetTransparentContainer)
		case int64(genngap.IdGUAMI):
			gotGUAMI = ie.Value.GUAMI
		case int64(genngap.IdHandoverType):
			gotHoType = ie.Value.HandoverType
		case int64(genngap.IdUESecurityCapabilities):
			gotCaps = ie.Value.UESecurityCapabilities
		}
	}
	if gotAMFID != hoAMFID {
		t.Fatalf("HandoverRequest AMF-UE-NGAP-ID = %d", gotAMFID)
	}
	if gotHoType == nil || *gotHoType != genngap.HandoverTypeIntra5gs {
		t.Fatalf("HandoverType = %v, want intra5gs", gotHoType)
	}
	if gotNCC != 1 || !bytes.Equal(gotNH, bytes.Repeat([]byte{0x5a}, 32)) {
		t.Fatalf("Security Context {NCC=%d NH=%x}", gotNCC, gotNH)
	}
	if gotCaps == nil || gotCaps.NRencryptionAlgorithms.Bytes[0] != 0x80 || gotCaps.NRintegrityProtectionAlgorithms.Bytes[0] != 0x40 {
		t.Fatalf("UESecurityCapabilities = %+v (want NEA1 + NIA2 bits)", gotCaps)
	}
	if gotList == nil || len(*gotList) != 1 {
		t.Fatalf("setup list = %v", gotList)
	}
	item := (*gotList)[0]
	if int(item.PDUSessionID) != hoPSI || !bytes.Equal(item.HandoverRequestTransfer, []byte{0xa1, 0xa2, 0xa3}) {
		t.Fatalf("HOReq item = %+v", item)
	}
	if len(item.SNSSAI.SST) != 1 || item.SNSSAI.SST[0] != 1 {
		t.Fatalf("HOReq item SST = %v", item.SNSSAI.SST)
	}
	if !bytes.Equal(gotS2T, []byte{0xc0, 0xc1}) {
		t.Fatalf("source-to-target container not relayed: % x", gotS2T)
	}
	if gotGUAMI == nil || !bytes.Equal(gotGUAMI.PLMNIdentity, []byte{0x02, 0xF8, 0x39}) {
		t.Fatalf("GUAMI = %+v", gotGUAMI)
	}

	// Step 2 — HANDOVER REQUEST ACKNOWLEDGE from the target: source
	// gets the HANDOVER COMMAND (§9.2.3.2).
	rig.disp.peer.Phase = gmm.HOPhaseExecuting
	rig.s.dispatch(ctx, rig.target, encodeHandoverRequestAckPDU(t), 2)

	if rig.disp.gotAck.amfID != hoAMFID || rig.disp.gotAck.targetRanID != hoTargetRanID {
		t.Fatalf("ack dispatch got %d/%d", rig.disp.gotAck.amfID, rig.disp.gotAck.targetRanID)
	}
	if len(rig.disp.gotAck.admitted) != 1 || rig.disp.gotAck.admitted[0].PDUSessionID != hoPSI {
		t.Fatalf("admitted = %+v", rig.disp.gotAck.admitted)
	}
	// The admitted session's N2 blob must decode as a §9.3.4.2 setup
	// response transfer carrying the TARGET's DL tunnel — that is what
	// the SMF installs on the UPF (the N3 path switch).
	var resp genngap.PDUSessionResourceSetupResponseTransfer
	if err := resp.UnmarshalAPER(rig.disp.gotAck.admitted[0].N2SmInfo); err != nil {
		t.Fatalf("admitted N2SmInfo is not a setup response transfer: %v", err)
	}
	gt := resp.DLQosFlowPerTNLInformation.UPTransportLayerInformation.GTPTunnel
	if gt == nil || !bytes.Equal(gt.TransportLayerAddress.Bytes, []byte{10, 0, 0, 2}) ||
		!bytes.Equal(gt.GTPTEID, []byte{0x00, 0x00, 0x00, 0x99}) {
		t.Fatalf("converted DL tunnel = %+v", gt)
	}

	env = rig.source.lastEnvelope(t)
	if env.Type != wire.SuccessfulOutcome || env.ProcedureCode != procCodeHandoverPreparation {
		t.Fatalf("source got %s code %d, want HandoverCommand", env.Type, env.ProcedureCode)
	}
	var cmd genngap.HandoverCommand
	if err := cmd.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode HandoverCommand: %v", err)
	}
	var cmdRanID int64
	var cmdT2S []byte
	var cmdList *genngap.PDUSessionResourceHandoverList
	for i := range cmd.ProtocolIEs {
		ie := &cmd.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdRANUENGAPID):
			cmdRanID = int64(*ie.Value.RANUENGAPID)
		case int64(genngap.IdTargetToSourceTransparentContainer):
			cmdT2S = []byte(*ie.Value.TargetToSourceTransparentContainer)
		case int64(genngap.IdPDUSessionResourceHandoverList):
			cmdList = ie.Value.PDUSessionResourceHandoverList
		}
	}
	if cmdRanID != hoSourceRanID {
		t.Fatalf("HandoverCommand RAN-UE-NGAP-ID = %d, want the source's %d", cmdRanID, hoSourceRanID)
	}
	if !bytes.Equal(cmdT2S, []byte{0xe0, 0xe1}) {
		t.Fatalf("target-to-source container not relayed: % x", cmdT2S)
	}
	if cmdList == nil || len(*cmdList) != 1 || int((*cmdList)[0].PDUSessionID) != hoPSI {
		t.Fatalf("handover list = %v", cmdList)
	}

	// Step 3 — UPLINK RAN STATUS TRANSFER from the source is relayed
	// to the target as DOWNLINK RAN STATUS TRANSFER (§8.4.6/§8.4.7).
	ulPDU := encodeUplinkRANStatusTransferPDU(t)
	targetSentBefore := rig.target.sentCount()
	rig.s.dispatch(ctx, rig.source, ulPDU, 1)
	if rig.target.sentCount() != targetSentBefore+1 {
		t.Fatalf("RAN status not relayed to target")
	}
	env = rig.target.lastEnvelope(t)
	if env.ProcedureCode != procCodeDownlinkRANStatusTransfer {
		t.Fatalf("target got code %d, want DownlinkRANStatusTransfer", env.ProcedureCode)
	}
	var dl genngap.DownlinkRANStatusTransfer
	if err := dl.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode DownlinkRANStatusTransfer: %v", err)
	}
	for i := range dl.ProtocolIEs {
		ie := &dl.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdRANUENGAPID) && int64(*ie.Value.RANUENGAPID) != hoTargetRanID {
			t.Fatalf("relayed RAN-UE-NGAP-ID = %d, want the target's %d", int64(*ie.Value.RANUENGAPID), hoTargetRanID)
		}
	}

	// Step 4 — HANDOVER NOTIFY from the target: the source gets the
	// UE CONTEXT RELEASE COMMAND (§8.3.3.2, cause successful-handover)
	// and the UE's live association is rebound to the target.
	rig.s.dispatch(ctx, rig.target, encodeHandoverNotifyPDU(t), 2)
	if !rig.disp.notifyCalled {
		t.Fatalf("HandoverNotify not dispatched")
	}
	env = rig.source.lastEnvelope(t)
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != procCodeUEContextRelease {
		t.Fatalf("source got %s code %d, want UEContextReleaseCommand", env.Type, env.ProcedureCode)
	}
	var rel genngap.UEContextReleaseCommand
	if err := rel.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode UEContextReleaseCommand: %v", err)
	}
	for i := range rel.ProtocolIEs {
		ie := &rel.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdUENGAPIDs):
			pair := ie.Value.UENGAPIDs.UENGAPIDPair
			if pair == nil || int64(pair.AMFUENGAPID) != hoAMFID || int64(pair.RANUENGAPID) != hoSourceRanID {
				t.Fatalf("release UE-NGAP-IDs pair = %+v", pair)
			}
		case int64(genngap.IdCause):
			if ie.Value.Cause.RadioNetwork == nil || *ie.Value.Cause.RadioNetwork != genngap.CauseRadioNetworkSuccessfulHandover {
				t.Fatalf("release cause = %+v, want successful-handover", ie.Value.Cause)
			}
		}
	}
	if uc, ok := rig.s.lookupUEConn(hoAMFID); !ok || uc.conn != rig.target {
		t.Fatalf("UE association not rebound to the target")
	}

	// Step 5 — UE CONTEXT RELEASE COMPLETE from the source closes it.
	rig.s.dispatch(ctx, rig.source, encodeReleaseCompletePDU(t), 1)
	if !rig.disp.releasedCalled {
		t.Fatalf("release complete not dispatched")
	}
}

func encodeUplinkRANStatusTransferPDU(t *testing.T) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(hoAMFID)
	ranUeID := genngap.RANUENGAPID(hoSourceRanID)
	count := genngap.COUNTValueForPDCPSN12{PDCPSN12: 100, HFNPDCPSN12: 1}
	container := &genngap.RANStatusTransferTransparentContainer{
		DRBsSubjectToStatusTransferList: genngap.DRBsSubjectToStatusTransferList{{
			DRBID: genngap.DRBID(1),
			DRBStatusUL: genngap.DRBStatusUL{
				Present: genngap.DRBStatusULPresentDRBStatusUL12,
				DRBStatusUL12: &genngap.DRBStatusUL12{
					ULCOUNTValue: count,
				},
			},
			DRBStatusDL: genngap.DRBStatusDL{
				Present:       genngap.DRBStatusDLPresentDRBStatusDL12,
				DRBStatusDL12: &genngap.DRBStatusDL12{DLCOUNTValue: count},
			},
		}},
	}
	msg := &genngap.UplinkRANStatusTransfer{ProtocolIEs: []genngap.UplinkRANStatusTransferIEsEntry{
		{Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.UplinkRANStatusTransferIEsValue{Present: genngap.UplinkRANStatusTransferIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.UplinkRANStatusTransferIEsValue{Present: genngap.UplinkRANStatusTransferIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdRANStatusTransferTransparentContainer), Criticality: genngap.CriticalityReject,
			Value: genngap.UplinkRANStatusTransferIEsValue{Present: genngap.UplinkRANStatusTransferIEsValuePresentRANStatusTransferTransparentContainer, RANStatusTransferTransparentContainer: container}},
	}}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal UplinkRANStatusTransfer: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.InitiatingMessage, ProcedureCode: procCodeUplinkRANStatusTransfer,
		Criticality: wire.CriticalityIgnore, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

// TestHandoverRequired_UnknownTarget — a Target ID that resolves to no
// UDSF gnb-ctx record is rejected with HANDOVER PREPARATION FAILURE,
// cause radioNetwork/unknown-targetID (TS 38.413 §9.3.1.2).
func TestHandoverRequired_UnknownTarget(t *testing.T) {
	rig := newHOTestRig(t)
	rig.s.dispatch(context.Background(), rig.source,
		encodeHandoverRequiredPDU(t, []byte{0x01, 0x02, 0x03, 0x04}), 1)

	if rig.target.sentCount() != 0 {
		t.Fatalf("unknown target still received a PDU")
	}
	env := rig.source.lastEnvelope(t)
	assertPrepFailure(t, env, genngap.CauseRadioNetworkUnknownTargetID)
	if rig.disp.gotRequired.amfID != 0 {
		t.Fatalf("gmm dispatched for an unknown target")
	}
}

// TestHandoverRequired_TargetNotConnected — the target exists in UDSF
// but has no live association on this pod: cause transport/
// transport-resource-unavailable (connections are pod-local; no
// cross-pod N2 forwarding).
func TestHandoverRequired_TargetNotConnected(t *testing.T) {
	rig := newHOTestRig(t)
	rig.s.forgetGnb(rig.target.addr)
	rig.s.forgetGnbConn(rig.target.addr)

	rig.s.dispatch(context.Background(), rig.source,
		encodeHandoverRequiredPDU(t, []byte{0xdd, 0xee, 0xff, 0x00}), 1)

	env := rig.source.lastEnvelope(t)
	if env.Type != wire.UnsuccessfulOutcome || env.ProcedureCode != procCodeHandoverPreparation {
		t.Fatalf("source got %s code %d", env.Type, env.ProcedureCode)
	}
	var pf genngap.HandoverPreparationFailure
	if err := pf.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode HandoverPreparationFailure: %v", err)
	}
	for i := range pf.ProtocolIEs {
		ie := &pf.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdCause) {
			if ie.Value.Cause.Transport == nil || *ie.Value.Cause.Transport != genngap.CauseTransportTransportResourceUnavailable {
				t.Fatalf("cause = %+v, want transport-resource-unavailable", ie.Value.Cause)
			}
			return
		}
	}
	t.Fatalf("no Cause IE in HandoverPreparationFailure")
}

// TestHandoverRequired_GmmReject — the gmm layer refuses (e.g. UE not
// REGISTERED, or a handover already in flight): the source gets a
// preparation failure and nothing reaches the target.
func TestHandoverRequired_GmmReject(t *testing.T) {
	rig := newHOTestRig(t)
	rig.disp.requiredResult = nil
	rig.disp.requiredErr = gmm.ErrNoHandover

	rig.s.dispatch(context.Background(), rig.source,
		encodeHandoverRequiredPDU(t, []byte{0xdd, 0xee, 0xff, 0x00}), 1)

	if rig.target.sentCount() != 0 {
		t.Fatalf("target received a PDU despite the gmm reject")
	}
	env := rig.source.lastEnvelope(t)
	assertPrepFailure(t, env, genngap.CauseRadioNetworkUnspecified)
}

// TestHandoverFailure_RelaysCauseToSource — a HANDOVER FAILURE from
// the target aborts the preparation and forwards the target's cause in
// the HANDOVER PREPARATION FAILURE (TS 38.413 §8.4.1.3).
func TestHandoverFailure_RelaysCauseToSource(t *testing.T) {
	rig := newHOTestRig(t)
	amfUeID := genngap.AMFUENGAPID(hoAMFID)
	msg := &genngap.HandoverFailure{ProtocolIEs: []genngap.HandoverFailureIEsEntry{
		{Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityIgnore,
			Value: genngap.HandoverFailureIEsValue{Present: genngap.HandoverFailureIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdCause), Criticality: genngap.CriticalityIgnore,
			Value: genngap.HandoverFailureIEsValue{Present: genngap.HandoverFailureIEsValuePresentCause,
				Cause: causeRadioNetwork(genngap.CauseRadioNetworkNoRadioResourcesAvailableInTargetCell)}},
	}}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal HandoverFailure: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.UnsuccessfulOutcome, ProcedureCode: procCodeHandoverResourceAllocation,
		Criticality: wire.CriticalityReject, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	rig.s.dispatch(context.Background(), rig.target, pdu, 2)

	if !rig.disp.failureCalled {
		t.Fatalf("HandoverFailure not dispatched to gmm")
	}
	env := rig.source.lastEnvelope(t)
	assertPrepFailure(t, env, genngap.CauseRadioNetworkNoRadioResourcesAvailableInTargetCell)
}

// TestHandoverCancel — the source cancels: the target's prepared
// context is released (cause handover-cancelled) and the source gets
// HANDOVER CANCEL ACKNOWLEDGE (TS 38.413 §8.4.5.2).
func TestHandoverCancel(t *testing.T) {
	rig := newHOTestRig(t)
	rig.s.dispatch(context.Background(), rig.source, encodeHandoverCancelPDU(t), 1)

	if !rig.disp.cancelCalled {
		t.Fatalf("HandoverCancel not dispatched to gmm")
	}
	// Target got the release with cause handover-cancelled.
	env := rig.target.lastEnvelope(t)
	if env.ProcedureCode != procCodeUEContextRelease {
		t.Fatalf("target got code %d, want UEContextReleaseCommand", env.ProcedureCode)
	}
	var rel genngap.UEContextReleaseCommand
	if err := rel.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode UEContextReleaseCommand: %v", err)
	}
	for i := range rel.ProtocolIEs {
		ie := &rel.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdCause) {
			if ie.Value.Cause.RadioNetwork == nil || *ie.Value.Cause.RadioNetwork != genngap.CauseRadioNetworkHandoverCancelled {
				t.Fatalf("target release cause = %+v, want handover-cancelled", ie.Value.Cause)
			}
		}
	}
	// Source got the cancel acknowledge.
	env = rig.source.lastEnvelope(t)
	if env.Type != wire.SuccessfulOutcome || env.ProcedureCode != procCodeHandoverCancel {
		t.Fatalf("source got %s code %d, want HandoverCancelAcknowledge", env.Type, env.ProcedureCode)
	}
	var ack genngap.HandoverCancelAcknowledge
	if err := ack.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode HandoverCancelAcknowledge: %v", err)
	}
	for i := range ack.ProtocolIEs {
		ie := &ack.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdAMFUENGAPID) && int64(*ie.Value.AMFUENGAPID) != hoAMFID {
			t.Fatalf("cancel-ack AMF-UE-NGAP-ID = %d", int64(*ie.Value.AMFUENGAPID))
		}
	}
}

// TestUplinkRANStatusTransfer_DroppedOutsideExecuting — a status
// transfer with no commanded handover is dropped (mirror of TS 38.413
// §8.4.7.3's "no prepared handover exists ... ignore the message").
func TestUplinkRANStatusTransfer_DroppedOutsideExecuting(t *testing.T) {
	rig := newHOTestRig(t)
	rig.disp.peer.Phase = gmm.HOPhaseNone
	rig.s.dispatch(context.Background(), rig.source, encodeUplinkRANStatusTransferPDU(t), 1)
	if rig.target.sentCount() != 0 {
		t.Fatalf("RAN status relayed outside EXECUTING")
	}
}

// TestConvertAckTransfer_NoFlows — an ack transfer with no QoS flows
// cannot be converted (the SMF's setup-response parser requires the
// flow list); the conversion must error rather than emit junk.
func TestConvertAckTransfer_NoFlows(t *testing.T) {
	blob, err := (&genngap.HandoverRequestAcknowledgeTransfer{
		DLNGUUPTNLInformation: genngap.UPTransportLayerInformation{
			Present: genngap.UPTransportLayerInformationPresentGTPTunnel,
			GTPTunnel: &genngap.GTPTunnel{
				TransportLayerAddress: genngap.TransportLayerAddress{Bytes: []byte{10, 0, 0, 2}, BitLength: 32},
				GTPTEID:               genngap.GTPTEID([]byte{0, 0, 0, 1}),
			},
		},
	}).MarshalAPER()
	if err != nil {
		// The codec itself may refuse the sizeLB:1 violation — equally
		// acceptable; nothing to convert then.
		t.Skipf("codec refused empty flow list at marshal time: %v", err)
	}
	if _, err := convertAckTransferToSetupResponse(blob); err == nil {
		t.Fatalf("conversion accepted an ack transfer with no QoS flows")
	}
}

func assertPrepFailure(t *testing.T, env *wire.Envelope, want genngap.CauseRadioNetwork) {
	t.Helper()
	if env.Type != wire.UnsuccessfulOutcome || env.ProcedureCode != procCodeHandoverPreparation {
		t.Fatalf("got %s code %d, want HandoverPreparationFailure", env.Type, env.ProcedureCode)
	}
	var pf genngap.HandoverPreparationFailure
	if err := pf.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode HandoverPreparationFailure: %v", err)
	}
	var gotAMF, gotRAN int64
	var cause *genngap.Cause
	for i := range pf.ProtocolIEs {
		ie := &pf.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			gotAMF = int64(*ie.Value.AMFUENGAPID)
		case int64(genngap.IdRANUENGAPID):
			gotRAN = int64(*ie.Value.RANUENGAPID)
		case int64(genngap.IdCause):
			cause = ie.Value.Cause
		}
	}
	if gotAMF != hoAMFID || gotRAN != hoSourceRanID {
		t.Fatalf("prep-failure IDs = %d/%d", gotAMF, gotRAN)
	}
	if cause == nil || cause.RadioNetwork == nil || *cause.RadioNetwork != want {
		t.Fatalf("prep-failure cause = %+v, want radioNetwork(%d)", cause, want)
	}
}
