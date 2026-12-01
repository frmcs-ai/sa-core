// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// uectxrelease_test.go — handler-level tests for the NGAP side of AN
// Release (TS 38.413 §8.3.2/§8.3.3, TS 23.502 §4.2.6) and the PDU
// Session Resource Setup Response forwarding leg (TS 38.413 §8.2.1):
// real wire PDUs in and out of Server.dispatch, with the gmm surface
// faked (the state transitions have their own pure-handler suite in
// internal/gmm/anrelease_test.go).
package ngap

import (
	"context"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

const (
	relAMFID = int64(0x77)
	relRanID = int64(21)
	relPSI   = 5
)

// fakeCMDispatcher scripts the gmm connection-management surface.
type fakeCMDispatcher struct {
	info       *gmm.ANReleaseInfo
	requestErr error

	gotRequested struct {
		amfID, ranID int64
		called       bool
	}
	completeCalled bool
	completeErr    error

	setupResponses []struct {
		amfID    int64
		psi      int
		transfer []byte
	}

	modifyResponses []struct {
		amfID    int64
		psi      int
		transfer []byte
		failed   bool
	}
}

func (f *fakeCMDispatcher) DispatchANReleaseRequested(_ context.Context, amfID, ranID int64) (*gmm.ANReleaseInfo, error) {
	f.gotRequested.amfID, f.gotRequested.ranID = amfID, ranID
	f.gotRequested.called = true
	return f.info, f.requestErr
}
func (f *fakeCMDispatcher) DispatchANReleaseComplete(_ context.Context, _ int64) error {
	f.completeCalled = true
	return f.completeErr
}
func (f *fakeCMDispatcher) DispatchN2SetupResponse(_ context.Context, amfID int64, psi int, transfer []byte) error {
	f.setupResponses = append(f.setupResponses, struct {
		amfID    int64
		psi      int
		transfer []byte
	}{amfID, psi, append([]byte(nil), transfer...)})
	return nil
}

func (f *fakeCMDispatcher) DispatchN2ModifyResponse(_ context.Context, amfID int64, psi int, transfer []byte, failed bool) error {
	f.modifyResponses = append(f.modifyResponses, struct {
		amfID    int64
		psi      int
		transfer []byte
		failed   bool
	}{amfID, psi, append([]byte(nil), transfer...), failed})
	return nil
}

// encodeUEContextReleaseRequestPDU mirrors the RAN side (gNB or N3IWF
// — cf. nf/n3iwf/n2/uectxrelease.go) building a §9.2.2.4 UE CONTEXT
// RELEASE REQUEST with the mandatory AMF/RAN UE NGAP IDs + Cause and
// the optional PDU Session Resource List.
func encodeUEContextReleaseRequestPDU(t *testing.T, amfID, ranID int64, psis []int) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(ranID)
	rnCause := genngap.CauseRadioNetworkUserInactivity

	msg := &genngap.UEContextReleaseRequest{}
	msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.UEContextReleaseRequestIEsEntry{
		Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityReject,
		Value: genngap.UEContextReleaseRequestIEsValue{
			Present: genngap.UEContextReleaseRequestIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
		},
	})
	msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.UEContextReleaseRequestIEsEntry{
		Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityReject,
		Value: genngap.UEContextReleaseRequestIEsValue{
			Present: genngap.UEContextReleaseRequestIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
		},
	})
	if len(psis) > 0 {
		var list genngap.PDUSessionResourceListCxtRelReq
		for _, psi := range psis {
			list = append(list, genngap.PDUSessionResourceItemCxtRelReq{
				PDUSessionID: genngap.PDUSessionID(psi),
			})
		}
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.UEContextReleaseRequestIEsEntry{
			Id: genngap.ProtocolIEID(genngap.IdPDUSessionResourceListCxtRelReq), Criticality: genngap.CriticalityReject,
			Value: genngap.UEContextReleaseRequestIEsValue{
				Present:                         genngap.UEContextReleaseRequestIEsValuePresentPDUSessionResourceListCxtRelReq,
				PDUSessionResourceListCxtRelReq: &list,
			},
		})
	}
	msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.UEContextReleaseRequestIEsEntry{
		Id: genngap.ProtocolIEID(genngap.IdCause), Criticality: genngap.CriticalityIgnore,
		Value: genngap.UEContextReleaseRequestIEsValue{
			Present: genngap.UEContextReleaseRequestIEsValuePresentCause,
			Cause: &genngap.Cause{
				Present:      genngap.CausePresentRadioNetwork,
				RadioNetwork: &rnCause,
			},
		},
	})
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal UEContextReleaseRequest: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeUEContextReleaseRequest,
		Criticality:   wire.CriticalityIgnore,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

// encodeUEContextReleaseCompletePDU builds the RAN's §9.2.2.6
// UE CONTEXT RELEASE COMPLETE (successful outcome of procedure 41).
func encodeUEContextReleaseCompletePDU(t *testing.T, amfID, ranID int64) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(ranID)
	msg := &genngap.UEContextReleaseComplete{
		ProtocolIEs: []genngap.UEContextReleaseCompleteIEsEntry{
			{
				Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.UEContextReleaseCompleteIEsValue{
					Present: genngap.UEContextReleaseCompleteIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.UEContextReleaseCompleteIEsValue{
					Present: genngap.UEContextReleaseCompleteIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal UEContextReleaseComplete: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: procCodeUEContextRelease,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

// TestUEContextReleaseRequest_FullSequence — proc-42 wire pin + the
// AN-release handler sequence: the request reaches the gmm surface,
// the UE CONTEXT RELEASE COMMAND goes back on the same association
// with the relayed cause, and the RELEASE COMPLETE closes the release
// (CM-IDLE dispatch + live-association forget).
func TestUEContextReleaseRequest_FullSequence(t *testing.T) {
	s := newTestServer()
	disp := &fakeCMDispatcher{info: &gmm.ANReleaseInfo{
		RANUENGAPID: relRanID,
		SUPI:        "imsi-001010000000001",
		PDUSessions: []gmm.PDUSessionRef{{PDUSessionID: relPSI, SmContextRef: "ref-5"}},
	}}
	s.cmDisp = disp
	conn := &hoConn{addr: "ran-node:1"}
	s.rememberUEConn(relAMFID, conn, 1)

	// 1. RAN → AMF: UE CONTEXT RELEASE REQUEST (§8.3.2, code 42).
	s.dispatch(context.Background(), conn, encodeUEContextReleaseRequestPDU(t, relAMFID, relRanID, []int{relPSI}), 1)

	if !disp.gotRequested.called {
		t.Fatal("DispatchANReleaseRequested should run")
	}
	if disp.gotRequested.amfID != relAMFID || disp.gotRequested.ranID != relRanID {
		t.Fatalf("dispatched IDs = (%d,%d), want (%d,%d)",
			disp.gotRequested.amfID, disp.gotRequested.ranID, relAMFID, relRanID)
	}

	// 2. AMF → RAN: UE CONTEXT RELEASE COMMAND (§8.3.3, code 41).
	env := conn.lastEnvelope(t)
	if env.ProcedureCode != procCodeUEContextRelease || env.Type != wire.InitiatingMessage {
		t.Fatalf("sent PDU = code %d / %s, want UEContextRelease initiating",
			env.ProcedureCode, env.Type)
	}
	var cmd genngap.UEContextReleaseCommand
	if err := cmd.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode UEContextReleaseCommand: %v", err)
	}
	var sawIDs, sawCause bool
	for _, ie := range cmd.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdUENGAPIDs):
			ids := ie.Value.UENGAPIDs
			if ids == nil || ids.Present != genngap.UENGAPIDsPresentUENGAPIDPair || ids.UENGAPIDPair == nil {
				t.Fatal("Release Command should carry the UE-NGAP-IDs pair")
			}
			if int64(ids.UENGAPIDPair.AMFUENGAPID) != relAMFID || int64(ids.UENGAPIDPair.RANUENGAPID) != relRanID {
				t.Fatalf("Release Command IDs = (%d,%d), want (%d,%d)",
					ids.UENGAPIDPair.AMFUENGAPID, ids.UENGAPIDPair.RANUENGAPID, relAMFID, relRanID)
			}
			sawIDs = true
		case int64(genngap.IdCause):
			c := ie.Value.Cause
			if c == nil || c.Present != genngap.CausePresentRadioNetwork ||
				c.RadioNetwork == nil || *c.RadioNetwork != genngap.CauseRadioNetworkUserInactivity {
				t.Fatalf("Release Command cause should relay radioNetwork/user-inactivity (§8.3.3.2), got %+v", c)
			}
			sawCause = true
		}
	}
	if !sawIDs || !sawCause {
		t.Fatal("Release Command missing a mandatory IE (§9.2.2.5)")
	}

	// 3. RAN → AMF: UE CONTEXT RELEASE COMPLETE (§8.3.3) closes the
	//    release: CM-IDLE dispatch + the live association forgotten so
	//    the next SMF downlink takes the paging path.
	s.dispatch(context.Background(), conn, encodeUEContextReleaseCompletePDU(t, relAMFID, relRanID), 1)
	if !disp.completeCalled {
		t.Fatal("DispatchANReleaseComplete should run on RELEASE COMPLETE")
	}
	if _, ok := s.lookupUEConn(relAMFID); ok {
		t.Fatal("UE's live association should be forgotten after the release")
	}
}

// TestUEContextReleaseRequest_GmmReject — a rejected dispatch (unknown
// UE, handover in flight) must not emit a Release Command.
func TestUEContextReleaseRequest_GmmReject(t *testing.T) {
	s := newTestServer()
	disp := &fakeCMDispatcher{requestErr: gmm.ErrNoANRelease}
	s.cmDisp = disp
	conn := &hoConn{addr: "ran-node:1"}

	s.dispatch(context.Background(), conn, encodeUEContextReleaseRequestPDU(t, relAMFID, relRanID, nil), 1)
	if conn.sentCount() != 0 {
		t.Fatal("no Release Command should be sent when the gmm dispatch rejects")
	}
}

// TestReleaseComplete_NoANRelease_KeepsConn — a RELEASE COMPLETE
// answering something other than an AN release (gmm says
// ErrNoANRelease) must not drop the UE's live association.
func TestReleaseComplete_NoANRelease_KeepsConn(t *testing.T) {
	s := newTestServer()
	disp := &fakeCMDispatcher{completeErr: gmm.ErrNoANRelease}
	s.cmDisp = disp
	conn := &hoConn{addr: "ran-node:1"}
	s.rememberUEConn(relAMFID, conn, 1)

	s.dispatch(context.Background(), conn, encodeUEContextReleaseCompletePDU(t, relAMFID, relRanID), 1)
	if _, ok := s.lookupUEConn(relAMFID); !ok {
		t.Fatal("live association must survive a non-AN-release COMPLETE")
	}
}

// TestPDUSessionResourceSetupResponse_ForwardsToSMF — the gNB's
// §9.3.4.2 Setup Response Transfer is forwarded per session to the
// gmm surface (which drives the SMF's PDU_RES_SETUP_RSP modify).
func TestPDUSessionResourceSetupResponse_ForwardsToSMF(t *testing.T) {
	s := newTestServer()
	disp := &fakeCMDispatcher{}
	s.cmDisp = disp
	conn := &hoConn{addr: "ran-node:1"}

	transfer := []byte{0xde, 0xad, 0xbe, 0xef}
	amfUeID := genngap.AMFUENGAPID(relAMFID)
	ranUeID := genngap.RANUENGAPID(relRanID)
	list := genngap.PDUSessionResourceSetupListSURes{{
		PDUSessionID:                            genngap.PDUSessionID(relPSI),
		PDUSessionResourceSetupResponseTransfer: transfer,
	}}
	msg := &genngap.PDUSessionResourceSetupResponse{
		ProtocolIEs: []genngap.PDUSessionResourceSetupResponseIEsEntry{
			{
				Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.PDUSessionResourceSetupResponseIEsValue{
					Present: genngap.PDUSessionResourceSetupResponseIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.PDUSessionResourceSetupResponseIEsValue{
					Present: genngap.PDUSessionResourceSetupResponseIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdPDUSessionResourceSetupListSURes), Criticality: genngap.CriticalityIgnore,
				Value: genngap.PDUSessionResourceSetupResponseIEsValue{
					Present:                          genngap.PDUSessionResourceSetupResponseIEsValuePresentPDUSessionResourceSetupListSURes,
					PDUSessionResourceSetupListSURes: &list,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal PDUSessionResourceSetupResponse: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: procCodePDUSessionResourceSetup,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}

	s.dispatch(context.Background(), conn, pdu, 1)

	if len(disp.setupResponses) != 1 {
		t.Fatalf("forwarded %d setup responses, want 1", len(disp.setupResponses))
	}
	got := disp.setupResponses[0]
	if got.amfID != relAMFID || got.psi != relPSI {
		t.Fatalf("forwarded (amfID=%d psi=%d), want (%d,%d)", got.amfID, got.psi, relAMFID, relPSI)
	}
	if string(got.transfer) != string(transfer) {
		t.Fatalf("transfer = % x, want % x", got.transfer, transfer)
	}
}
