// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pdumodify_test.go — wire-level tests for the NGAP PDU Session
// Resource Modify legs (TS 38.413 §8.2.3): the SMF-initiated N1N2
// with a Modify Request Transfer becomes a §9.2.1.5 PDU SESSION
// RESOURCE MODIFY REQUEST toward the gNB, and the gNB's §9.2.1.6
// RESPONSE (modified + failed-to-modify lists) is forwarded to the
// gmm surface per session. Same conventions as downlink_test.go /
// uectxrelease_test.go: real PDUs through Server.dispatch, fakes for
// the gmm surface.
package ngap

import (
	"context"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// TestDeliverN1N2_PDUSessionResourceModify verifies that an
// SMF-initiated N1/N2 with a modify transfer is delivered to the UE's
// gNB as a PDU Session Resource Modify Request (TS 38.413 §9.2.1.5)
// carrying the N1 NAS message as the modify item's NAS-PDU and the N2
// transfer as the item's §9.3.4.3 octet string.
func TestDeliverN1N2_PDUSessionResourceModify(t *testing.T) {
	s := newTestServer()
	conn := &capConn{}
	const amfID, ranID = int64(0x1122334455), int64(0x66778899)
	s.rememberUEConn(amfID, conn, 2)

	n1 := []byte{0x2e, 0x05, 0x00, 0xcb} // stub 5GSM MODIFICATION COMMAND header
	n2 := []byte{0xde, 0xad, 0xbe, 0xef} // stub modify transfer APER blob
	err := s.DeliverN1N2(N1N2{
		AMFUENGAPID:      amfID,
		RANUENGAPID:      ranID,
		PDUSessionID:     5,
		N1:               n1,
		N2ModifyTransfer: n2,
	})
	if err != nil {
		t.Fatalf("DeliverN1N2: %v", err)
	}

	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.sent) != 1 {
		t.Fatalf("sent %d PDUs, want 1", len(conn.sent))
	}
	if conn.stream != 2 {
		t.Fatalf("sent on stream %d, want 2 (the UE's bound stream)", conn.stream)
	}

	env, err := wire.Decode(conn.sent[0])
	if err != nil {
		t.Fatalf("decode NGAP envelope: %v", err)
	}
	if env.ProcedureCode != procCodePDUSessionResourceModify {
		t.Fatalf("procedureCode = %d, want %d (PDU Session Resource Modify)",
			env.ProcedureCode, procCodePDUSessionResourceModify)
	}
	if env.Type != wire.InitiatingMessage {
		t.Fatalf("message type = %s, want InitiatingMessage", env.Type.String())
	}
	var req genngap.PDUSessionResourceModifyRequest
	if err := req.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode PDUSessionResourceModifyRequest: %v", err)
	}

	var gotAMF, gotRAN int64
	var list *genngap.PDUSessionResourceModifyListModReq
	for i := range req.ProtocolIEs {
		ie := &req.ProtocolIEs[i]
		switch {
		case ie.Value.AMFUENGAPID != nil:
			gotAMF = int64(*ie.Value.AMFUENGAPID)
		case ie.Value.RANUENGAPID != nil:
			gotRAN = int64(*ie.Value.RANUENGAPID)
		case ie.Value.PDUSessionResourceModifyListModReq != nil:
			list = ie.Value.PDUSessionResourceModifyListModReq
		}
	}
	if gotAMF != amfID || gotRAN != ranID {
		t.Fatalf("NGAP IDs = amf %#x ran %#x, want %#x/%#x", gotAMF, gotRAN, amfID, ranID)
	}
	if list == nil || len(*list) != 1 {
		t.Fatalf("modify list = %v, want exactly 1 item", list)
	}
	item := (*list)[0]
	if int(item.PDUSessionID) != 5 {
		t.Fatalf("item PDU session ID = %d, want 5", item.PDUSessionID)
	}
	if item.NASPDU == nil || string(*item.NASPDU) != string(n1) {
		t.Fatalf("item NAS-PDU = %v, want the N1 command %x", item.NASPDU, n1)
	}
	if string(item.PDUSessionResourceModifyRequestTransfer) != string(n2) {
		t.Fatalf("item transfer = %x, want %x", item.PDUSessionResourceModifyRequestTransfer, n2)
	}
}

// encodeModifyResponsePDU mirrors the gNB side building a §9.2.1.6
// PDU SESSION RESOURCE MODIFY RESPONSE with an optional modified list
// and an optional failed-to-modify list.
func encodeModifyResponsePDU(t *testing.T, amfID, ranID int64, modified map[int][]byte, failed map[int][]byte) []byte {
	t.Helper()
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(ranID)
	msg := &genngap.PDUSessionResourceModifyResponse{
		ProtocolIEs: []genngap.PDUSessionResourceModifyResponseIEsEntry{
			{
				Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.PDUSessionResourceModifyResponseIEsValue{
					Present:     genngap.PDUSessionResourceModifyResponseIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &amfUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.PDUSessionResourceModifyResponseIEsValue{
					Present:     genngap.PDUSessionResourceModifyResponseIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ranUeID,
				},
			},
		},
	}
	if len(modified) > 0 {
		var list genngap.PDUSessionResourceModifyListModRes
		for psi, transfer := range modified {
			list = append(list, genngap.PDUSessionResourceModifyItemModRes{
				PDUSessionID:                             genngap.PDUSessionID(psi),
				PDUSessionResourceModifyResponseTransfer: transfer,
			})
		}
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.PDUSessionResourceModifyResponseIEsEntry{
			Id: genngap.ProtocolIEID(genngap.IdPDUSessionResourceModifyListModRes), Criticality: genngap.CriticalityIgnore,
			Value: genngap.PDUSessionResourceModifyResponseIEsValue{
				Present:                            genngap.PDUSessionResourceModifyResponseIEsValuePresentPDUSessionResourceModifyListModRes,
				PDUSessionResourceModifyListModRes: &list,
			},
		})
	}
	if len(failed) > 0 {
		var list genngap.PDUSessionResourceFailedToModifyListModRes
		for psi, transfer := range failed {
			list = append(list, genngap.PDUSessionResourceFailedToModifyItemModRes{
				PDUSessionID: genngap.PDUSessionID(psi),
				PDUSessionResourceModifyUnsuccessfulTransfer: transfer,
			})
		}
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.PDUSessionResourceModifyResponseIEsEntry{
			Id: genngap.ProtocolIEID(genngap.IdPDUSessionResourceFailedToModifyListModRes), Criticality: genngap.CriticalityIgnore,
			Value: genngap.PDUSessionResourceModifyResponseIEsValue{
				Present: genngap.PDUSessionResourceModifyResponseIEsValuePresentPDUSessionResourceFailedToModifyListModRes,
				PDUSessionResourceFailedToModifyListModRes: &list,
			},
		})
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal PDUSessionResourceModifyResponse: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: procCodePDUSessionResourceModify,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

// TestPDUSessionResourceModifyResponse_ForwardsToSMF — proc-26 wire
// routing of the response direction: both the §9.3.4.4 Modify
// Response Transfer and the §9.3.4.17 Unsuccessful Transfer reach the
// gmm surface, tagged success/failure (TS 38.413 §8.2.3.2 transparent
// transfer to the SMF).
func TestPDUSessionResourceModifyResponse_ForwardsToSMF(t *testing.T) {
	disp := &fakeCMDispatcher{}
	s := newTestServer()
	s.cmDisp = disp
	conn := &capConn{}

	okTransfer := []byte{0x0a, 0x0b}
	failTransfer := []byte{0x0c, 0x0d}
	pdu := encodeModifyResponsePDU(t, relAMFID, relRanID,
		map[int][]byte{relPSI: okTransfer},
		map[int][]byte{7: failTransfer})
	s.dispatch(context.Background(), conn, pdu, 0)

	if len(disp.modifyResponses) != 2 {
		t.Fatalf("forwarded %d outcomes, want 2 (modified + failed)", len(disp.modifyResponses))
	}
	var sawOK, sawFail bool
	for _, r := range disp.modifyResponses {
		if r.amfID != relAMFID {
			t.Fatalf("forwarded amfUeNgapId = %d, want %d", r.amfID, relAMFID)
		}
		switch {
		case !r.failed && r.psi == relPSI && string(r.transfer) == string(okTransfer):
			sawOK = true
		case r.failed && r.psi == 7 && string(r.transfer) == string(failTransfer):
			sawFail = true
		default:
			t.Fatalf("unexpected forwarded outcome %+v", r)
		}
	}
	if !sawOK || !sawFail {
		t.Fatalf("outcomes = ok:%t fail:%t, want both", sawOK, sawFail)
	}
}

// TestPDUSessionResourceModifyResponse_NoSessions — a response with
// neither a modified nor a failed list carries no per-session outcome
// (both lists are optional in §9.2.1.6); nothing is forwarded.
func TestPDUSessionResourceModifyResponse_NoSessions(t *testing.T) {
	disp := &fakeCMDispatcher{}
	s := newTestServer()
	s.cmDisp = disp
	conn := &capConn{}

	pdu := encodeModifyResponsePDU(t, relAMFID, relRanID, nil, nil)
	s.dispatch(context.Background(), conn, pdu, 0)

	if len(disp.modifyResponses) != 0 {
		t.Fatalf("forwarded %d outcomes for an empty response, want 0", len(disp.modifyResponses))
	}
}
