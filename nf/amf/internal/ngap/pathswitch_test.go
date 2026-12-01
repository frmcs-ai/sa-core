// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pathswitch_test.go — handler-level tests for the NGAP side of the
// Xn path switch (TS 38.413 §8.4.4): real wire PDUs in and out of
// Server.dispatch, with the gmm surface faked (the state transition
// has its own pure-handler suite in internal/gmm/pathswitch_test.go).
// Every outbound message is decoded back from the captured wire bytes
// and pinned IE-by-IE — same conventions as handover_test.go.
package ngap

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

const (
	psAMFID    = int64(0x77)
	psNewRanID = int64(4242)
	psGnbHex   = "ddeeff00"
	psPSI      = 5
)

// fakePSDispatcher scripts the gmm path-switch surface.
type fakePSDispatcher struct {
	result *gmm.PathSwitchResult
	err    error

	got struct {
		amfID, ranID int64
		gnbHex       string
		sessions     []gmm.PSSwitchSession
	}
	called bool
}

func (f *fakePSDispatcher) DispatchPathSwitchRequest(_ context.Context, amfID, ranID int64, gnbHex string, sessions []gmm.PSSwitchSession) (*gmm.PathSwitchResult, error) {
	f.called = true
	f.got.amfID, f.got.ranID = amfID, ranID
	f.got.gnbHex, f.got.sessions = gnbHex, sessions
	return f.result, f.err
}

type psTestRig struct {
	s    *Server
	gnb  *hoConn
	disp *fakePSDispatcher
}

func newPSTestRig(t *testing.T) *psTestRig {
	t.Helper()
	s := newTestServer()
	gnb := &hoConn{addr: "new-gnb:1"}
	s.rememberGnb(gnb.addr, psGnbHex)
	s.rememberGnbConn(gnb, 1, &GnbContext{GlobalGnbIDHex: psGnbHex})
	disp := &fakePSDispatcher{
		result: &gmm.PathSwitchResult{
			NCC:      2,
			NH:       bytes.Repeat([]byte{0x6b}, 32),
			Switched: []int{psPSI},
		},
	}
	s.psDisp = disp
	return &psTestRig{s: s, gnb: gnb, disp: disp}
}

// psTransfer builds a target-side §9.3.4.8 Path Switch Request
// Transfer carrying the new gNB's DL GTP tunnel.
func psTransfer(t *testing.T) []byte {
	t.Helper()
	blob, err := (&genngap.PathSwitchRequestTransfer{
		DLNGUUPTNLInformation: genngap.UPTransportLayerInformation{
			Present: genngap.UPTransportLayerInformationPresentGTPTunnel,
			GTPTunnel: &genngap.GTPTunnel{
				TransportLayerAddress: genngap.TransportLayerAddress{Bytes: []byte{10, 0, 0, 3}, BitLength: 32},
				GTPTEID:               genngap.GTPTEID([]byte{0x00, 0x00, 0x00, 0xab}),
			},
		},
		QosFlowAcceptedList: genngap.QosFlowAcceptedList{
			{QosFlowIdentifier: genngap.QosFlowIdentifier(1)},
		},
	}).MarshalAPER()
	if err != nil {
		t.Fatalf("marshal PathSwitchRequestTransfer: %v", err)
	}
	return blob
}

// encodePathSwitchRequestPDU builds the PATH SWITCH REQUEST
// (TS 38.413 §9.2.3.8) the new serving gNB would send.
func encodePathSwitchRequestPDU(t *testing.T, psis ...int) []byte {
	t.Helper()
	ranUeID := genngap.RANUENGAPID(psNewRanID)
	amfUeID := genngap.AMFUENGAPID(psAMFID)
	var list genngap.PDUSessionResourceToBeSwitchedDLList
	for _, psi := range psis {
		list = append(list, genngap.PDUSessionResourceToBeSwitchedDLItem{
			PDUSessionID:              genngap.PDUSessionID(psi),
			PathSwitchRequestTransfer: psTransfer(t),
		})
	}
	msg := &genngap.PathSwitchRequest{ProtocolIEs: []genngap.PathSwitchRequestIEsEntry{
		{Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.PathSwitchRequestIEsValue{Present: genngap.PathSwitchRequestIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdSourceAMFUENGAPID), Criticality: genngap.CriticalityReject,
			Value: genngap.PathSwitchRequestIEsValue{Present: genngap.PathSwitchRequestIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID}},
		{Id: genngap.ProtocolIEID(genngap.IdPDUSessionResourceToBeSwitchedDLList), Criticality: genngap.CriticalityReject,
			Value: genngap.PathSwitchRequestIEsValue{Present: genngap.PathSwitchRequestIEsValuePresentPDUSessionResourceToBeSwitchedDLList, PDUSessionResourceToBeSwitchedDLList: &list}},
	}}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal PathSwitchRequest: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.InitiatingMessage, ProcedureCode: procCodePathSwitchRequest,
		Criticality: wire.CriticalityReject, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

// TestPathSwitchRequest_AckWirePins — happy path: the request is
// decoded, the transfer converted to the SMF's §9.3.4.2 shape, and
// the PATH SWITCH REQUEST ACKNOWLEDGE (§9.2.3.9) carries the fresh
// {NH, NCC} Security Context, the switched list and the mandatory
// Allowed NSSAI.
func TestPathSwitchRequest_AckWirePins(t *testing.T) {
	rig := newPSTestRig(t)
	rig.s.dispatch(context.Background(), rig.gnb, encodePathSwitchRequestPDU(t, psPSI), 1)

	// The gmm surface saw the decoded identities + converted transfer.
	if rig.disp.got.amfID != psAMFID || rig.disp.got.ranID != psNewRanID {
		t.Fatalf("dispatch got IDs %d/%d", rig.disp.got.amfID, rig.disp.got.ranID)
	}
	if rig.disp.got.gnbHex != psGnbHex {
		t.Fatalf("dispatch got gnb %q", rig.disp.got.gnbHex)
	}
	if len(rig.disp.got.sessions) != 1 || rig.disp.got.sessions[0].PDUSessionID != psPSI {
		t.Fatalf("sessions = %+v", rig.disp.got.sessions)
	}
	var conv genngap.PDUSessionResourceSetupResponseTransfer
	if err := conv.UnmarshalAPER(rig.disp.got.sessions[0].N2SmInfo); err != nil {
		t.Fatalf("converted N2SmInfo is not a §9.3.4.2 transfer: %v", err)
	}
	gt := conv.DLQosFlowPerTNLInformation.UPTransportLayerInformation.GTPTunnel
	if gt == nil || !bytes.Equal(gt.TransportLayerAddress.Bytes, []byte{10, 0, 0, 3}) ||
		!bytes.Equal(gt.GTPTEID, []byte{0x00, 0x00, 0x00, 0xab}) {
		t.Fatalf("converted DL tunnel = %+v", gt)
	}

	// Wire-pin the ACKNOWLEDGE.
	env := rig.gnb.lastEnvelope(t)
	if env.Type != wire.SuccessfulOutcome || env.ProcedureCode != procCodePathSwitchRequest {
		t.Fatalf("gNB got %s code %d, want PathSwitchRequestAcknowledge", env.Type, env.ProcedureCode)
	}
	var ack genngap.PathSwitchRequestAcknowledge
	if err := ack.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode PathSwitchRequestAcknowledge: %v", err)
	}
	var (
		gotAMF, gotRAN int64
		gotNCC         = int64(-1)
		gotNH          []byte
		gotSwitched    *genngap.PDUSessionResourceSwitchedList
		gotAllowed     *genngap.AllowedNSSAI
	)
	for i := range ack.ProtocolIEs {
		ie := &ack.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			gotAMF = int64(*ie.Value.AMFUENGAPID)
		case int64(genngap.IdRANUENGAPID):
			gotRAN = int64(*ie.Value.RANUENGAPID)
		case int64(genngap.IdSecurityContext):
			gotNCC = int64(ie.Value.SecurityContext.NextHopChainingCount)
			gotNH = ie.Value.SecurityContext.NextHopNH.Bytes
		case int64(genngap.IdPDUSessionResourceSwitchedList):
			gotSwitched = ie.Value.PDUSessionResourceSwitchedList
		case int64(genngap.IdAllowedNSSAI):
			gotAllowed = ie.Value.AllowedNSSAI
		}
	}
	if gotAMF != psAMFID || gotRAN != psNewRanID {
		t.Fatalf("ack IDs = %d/%d", gotAMF, gotRAN)
	}
	if gotNCC != 2 || !bytes.Equal(gotNH, bytes.Repeat([]byte{0x6b}, 32)) {
		t.Fatalf("Security Context {NCC=%d NH=%x}", gotNCC, gotNH)
	}
	if gotSwitched == nil || len(*gotSwitched) != 1 || int((*gotSwitched)[0].PDUSessionID) != psPSI {
		t.Fatalf("switched list = %v", gotSwitched)
	}
	var ackTr genngap.PathSwitchRequestAcknowledgeTransfer
	if err := ackTr.UnmarshalAPER((*gotSwitched)[0].PathSwitchRequestAcknowledgeTransfer); err != nil {
		t.Fatalf("switched item transfer not a §9.3.4.9 blob: %v", err)
	}
	if ackTr.ULNGUUPTNLInformation != nil {
		t.Fatalf("UL NG-U TNL included — the UL endpoint is unchanged and must be omitted")
	}
	if gotAllowed == nil || len(*gotAllowed) == 0 {
		t.Fatalf("Allowed NSSAI missing (mandatory, §9.2.3.9)")
	}
	if len((*gotAllowed)[0].SNSSAI.SST) != 1 || (*gotAllowed)[0].SNSSAI.SST[0] != 1 {
		t.Fatalf("Allowed NSSAI SST = %v, want the SST=1 default", (*gotAllowed)[0].SNSSAI.SST)
	}
	// The UE's live association is rebound to the new gNB.
	if uc, ok := rig.s.lookupUEConn(psAMFID); !ok || uc.conn != rig.gnb {
		t.Fatalf("UE association not bound to the new gNB")
	}
}

// TestPathSwitchRequest_ReleasedSessionsInAck — sessions the 5GC
// could not switch land in the PDU Session Resource Released List
// with a §9.3.4.20 unsuccessful transfer (TS 38.413 §8.4.4.2).
func TestPathSwitchRequest_ReleasedSessionsInAck(t *testing.T) {
	rig := newPSTestRig(t)
	rig.disp.result = &gmm.PathSwitchResult{
		NCC: 1, NH: bytes.Repeat([]byte{0x11}, 32),
		Switched: []int{psPSI}, Released: []int{6},
	}
	rig.s.dispatch(context.Background(), rig.gnb, encodePathSwitchRequestPDU(t, psPSI, 6), 1)

	env := rig.gnb.lastEnvelope(t)
	var ack genngap.PathSwitchRequestAcknowledge
	if err := ack.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode PathSwitchRequestAcknowledge: %v", err)
	}
	var released *genngap.PDUSessionResourceReleasedListPSAck
	for i := range ack.ProtocolIEs {
		ie := &ack.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdPDUSessionResourceReleasedListPSAck) {
			released = ie.Value.PDUSessionResourceReleasedListPSAck
		}
	}
	if released == nil || len(*released) != 1 || int((*released)[0].PDUSessionID) != 6 {
		t.Fatalf("released list = %v", released)
	}
	var unsucc genngap.PathSwitchRequestUnsuccessfulTransfer
	if err := unsucc.UnmarshalAPER((*released)[0].PathSwitchRequestUnsuccessfulTransfer); err != nil {
		t.Fatalf("released item transfer not a §9.3.4.20 blob: %v", err)
	}
	if unsucc.Cause.RadioNetwork == nil || *unsucc.Cause.RadioNetwork != genngap.CauseRadioNetworkUnspecified {
		t.Fatalf("released cause = %+v", unsucc.Cause)
	}
}

// TestPathSwitchRequest_UnknownUE_Failure — an unresolvable source
// AMF-UE-NGAP-ID answers PATH SWITCH REQUEST FAILURE with cause
// radioNetwork/unknown-local-UE-NGAP-ID (§9.3.1.2) and the mandatory
// released list covering every requested session.
func TestPathSwitchRequest_UnknownUE_Failure(t *testing.T) {
	rig := newPSTestRig(t)
	rig.disp.result = nil
	rig.disp.err = fmt.Errorf("gmm: load UE ctx: %w", state.ErrNotFound)

	rig.s.dispatch(context.Background(), rig.gnb, encodePathSwitchRequestPDU(t, psPSI), 1)

	env := rig.gnb.lastEnvelope(t)
	assertPathSwitchFailure(t, env, genngap.CauseRadioNetworkUnknownLocalUENGAPID, []int{psPSI})
}

// TestPathSwitchRequest_DuplicatePSI_Failure — several PDU Session ID
// IEs set to the same value ⇒ PATH SWITCH REQUEST FAILURE without
// touching the gmm layer (TS 38.413 §8.4.4.4).
func TestPathSwitchRequest_DuplicatePSI_Failure(t *testing.T) {
	rig := newPSTestRig(t)
	rig.s.dispatch(context.Background(), rig.gnb, encodePathSwitchRequestPDU(t, psPSI, psPSI), 1)

	if rig.disp.called {
		t.Fatalf("gmm dispatched despite duplicate PDU Session IDs")
	}
	env := rig.gnb.lastEnvelope(t)
	assertPathSwitchFailure(t, env, genngap.CauseRadioNetworkMultiplePDUSessionIDInstances, []int{psPSI, psPSI})
}

// TestPathSwitchRequest_AllSessionsFailed_Failure — "if the 5GC fails
// to switch the downlink termination point ... for all PDU session
// resources, the AMF shall send the PATH SWITCH REQUEST FAILURE"
// (TS 38.413 §8.4.4.3).
func TestPathSwitchRequest_AllSessionsFailed_Failure(t *testing.T) {
	rig := newPSTestRig(t)
	rig.disp.result = &gmm.PathSwitchResult{
		NCC: 1, NH: bytes.Repeat([]byte{0x11}, 32), Released: []int{psPSI},
	}
	rig.s.dispatch(context.Background(), rig.gnb, encodePathSwitchRequestPDU(t, psPSI), 1)

	env := rig.gnb.lastEnvelope(t)
	assertPathSwitchFailure(t, env, genngap.CauseRadioNetworkUnspecified, []int{psPSI})
}

func assertPathSwitchFailure(t *testing.T, env *wire.Envelope, want genngap.CauseRadioNetwork, psis []int) {
	t.Helper()
	if env.Type != wire.UnsuccessfulOutcome || env.ProcedureCode != procCodePathSwitchRequest {
		t.Fatalf("got %s code %d, want PathSwitchRequestFailure", env.Type, env.ProcedureCode)
	}
	var pf genngap.PathSwitchRequestFailure
	if err := pf.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode PathSwitchRequestFailure: %v", err)
	}
	var gotAMF, gotRAN int64
	var released *genngap.PDUSessionResourceReleasedListPSFail
	for i := range pf.ProtocolIEs {
		ie := &pf.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			gotAMF = int64(*ie.Value.AMFUENGAPID)
		case int64(genngap.IdRANUENGAPID):
			gotRAN = int64(*ie.Value.RANUENGAPID)
		case int64(genngap.IdPDUSessionResourceReleasedListPSFail):
			released = ie.Value.PDUSessionResourceReleasedListPSFail
		}
	}
	if gotAMF != psAMFID || gotRAN != psNewRanID {
		t.Fatalf("failure IDs = %d/%d", gotAMF, gotRAN)
	}
	if released == nil || len(*released) != len(psis) {
		t.Fatalf("released list = %v, want %d items", released, len(psis))
	}
	var unsucc genngap.PathSwitchRequestUnsuccessfulTransfer
	if err := unsucc.UnmarshalAPER((*released)[0].PathSwitchRequestUnsuccessfulTransfer); err != nil {
		t.Fatalf("released item transfer not a §9.3.4.20 blob: %v", err)
	}
	if unsucc.Cause.RadioNetwork == nil || *unsucc.Cause.RadioNetwork != want {
		t.Fatalf("failure cause = %+v, want radioNetwork(%d)", unsucc.Cause, want)
	}
}
