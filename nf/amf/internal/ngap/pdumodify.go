// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pdumodify.go — the NGAP side of PDU Session Resource Modify
// (TS 38.413 §8.2.3): the SMF changes dedicated QoS flows of an
// established PDU session (PCC-rule driven), the AMF carries the
// per-session Modify Request Transfer to the serving gNB and relays
// the gNB's answer back.
//
// Message flow (all message names TS 38.413):
//
//	SMF → AMF   N1N2MessageTransfer          n2InfoContent PDU_RES_MOD_REQ
//	AMF → RAN   PDU SESSION RESOURCE MODIFY REQUEST   §9.2.1.5 (code 26, initiating)
//	RAN → AMF   PDU SESSION RESOURCE MODIFY RESPONSE  §9.2.1.6 (code 26, successful)
//	AMF → SMF   UpdateSMContext  n2SmInfoType PDU_RES_MOD_RSP / PDU_RES_MOD_FAIL
//
// §8.2.3.2: "Upon reception of the PDU SESSION RESOURCE MODIFY
// RESPONSE message the AMF shall, for each PDU session indicated in
// the PDU Session ID IE, transfer transparently the PDU Session
// Resource Modify Response Transfer IE or PDU Session Resource Modify
// Unsuccessful Transfer IE to each SMF associated with the concerned
// PDU session" — the AMF holds no QoS-flow state of its own.
package ngap

import (
	"context"
	"fmt"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodePDUSessionResourceModify identifies the PDU Session Resource
// Modify elementary procedure (TS 38.413 §9.4 ASN.1:
// id-PDUSessionResourceModify ProcedureCode ::= 26, criticality
// reject).
const procCodePDUSessionResourceModify = 26

// encodePDUSessionResourceModifyRequest builds the NGAP PDU SESSION
// RESOURCE MODIFY REQUEST (TS 38.413 §9.2.1.5) carrying one PDU
// session's Modify Request Transfer (§9.3.4.3) and, when present, the
// N1 NAS message as the modify item's NAS-PDU — the gNB passes it to
// the UE only if at least one of the transfer's requests succeeds
// (§8.2.3.2). IE criticalities per the §9.2.1.5 table (AMF UE NGAP
// ID, RAN UE NGAP ID, PDU Session Resource Modify Request List: all
// reject).
func encodePDUSessionResourceModifyRequest(m N1N2) ([]byte, error) {
	amfID := genngap.AMFUENGAPID(m.AMFUENGAPID)
	ranID := genngap.RANUENGAPID(m.RANUENGAPID)

	item := genngap.PDUSessionResourceModifyItemModReq{
		PDUSessionID:                            genngap.PDUSessionID(m.PDUSessionID),
		PDUSessionResourceModifyRequestTransfer: append([]byte(nil), m.N2ModifyTransfer...),
	}
	if len(m.N1) > 0 {
		nas := genngap.NASPDU(append([]byte(nil), m.N1...))
		item.NASPDU = &nas
	}
	list := genngap.PDUSessionResourceModifyListModReq{item}

	msg := &genngap.PDUSessionResourceModifyRequest{
		ProtocolIEs: []genngap.PDUSessionResourceModifyRequestIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.PDUSessionResourceModifyRequestIEsValue{
					Present:     genngap.PDUSessionResourceModifyRequestIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &amfID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.PDUSessionResourceModifyRequestIEsValue{
					Present:     genngap.PDUSessionResourceModifyRequestIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ranID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdPDUSessionResourceModifyListModReq),
				Criticality: genngap.CriticalityReject,
				Value: genngap.PDUSessionResourceModifyRequestIEsValue{
					Present:                            genngap.PDUSessionResourceModifyRequestIEsValuePresentPDUSessionResourceModifyListModReq,
					PDUSessionResourceModifyListModReq: &list,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal PDUSessionResourceModifyRequest: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodePDUSessionResourceModify,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
}

// handlePDUSessionResourceModifyResponse processes the gNB's PDU
// SESSION RESOURCE MODIFY RESPONSE (TS 38.413 §9.2.1.6): each
// successfully modified session's §9.3.4.4 Response Transfer and each
// failed session's §9.3.4.17 Unsuccessful Transfer is forwarded
// transparently to the SMF (§8.2.3.2) via Nsmf_PDUSession
// UpdateSMContext (n2SmInfoType PDU_RES_MOD_RSP / PDU_RES_MOD_FAIL),
// where the per-flow acceptance is folded into the session's
// persisted flow state.
func (s *Server) handlePDUSessionResourceModifyResponse(ctx context.Context, conn IncomingConn, env *wire.Envelope) {
	if env.Type != wire.SuccessfulOutcome {
		s.log.Warn("ngap: PDUSessionResourceModify with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	if s.cmDisp == nil {
		s.log.Warn("ngap: PDUSessionResourceModifyResponse but no GMM dispatcher configured",
			"peer", conn.RemoteAddr())
		return
	}
	var rsp genngap.PDUSessionResourceModifyResponse
	if err := rsp.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: PDUSessionResourceModifyResponse decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var amfID int64
	var modified genngap.PDUSessionResourceModifyListModRes
	var failed genngap.PDUSessionResourceFailedToModifyListModRes
	for i := range rsp.ProtocolIEs {
		ie := &rsp.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdPDUSessionResourceModifyListModRes):
			if ie.Value.PDUSessionResourceModifyListModRes != nil {
				modified = *ie.Value.PDUSessionResourceModifyListModRes
			}
		case int64(genngap.IdPDUSessionResourceFailedToModifyListModRes):
			if ie.Value.PDUSessionResourceFailedToModifyListModRes != nil {
				failed = *ie.Value.PDUSessionResourceFailedToModifyListModRes
			}
		}
	}
	if amfID == 0 || (len(modified) == 0 && len(failed) == 0) {
		s.log.Warn("ngap: PDUSessionResourceModifyResponse without per-session outcome",
			"peer", conn.RemoteAddr(), "amfUeNgapId", amfID)
		return
	}
	for _, item := range modified {
		if err := s.cmDisp.DispatchN2ModifyResponse(ctx, amfID,
			int(item.PDUSessionID), item.PDUSessionResourceModifyResponseTransfer, false); err != nil {
			s.log.Warn("ngap: modify response forwarding to SMF failed",
				"amfUeNgapId", amfID, "pduSessionId", int(item.PDUSessionID), "err", err)
		}
	}
	for _, item := range failed {
		if err := s.cmDisp.DispatchN2ModifyResponse(ctx, amfID,
			int(item.PDUSessionID), item.PDUSessionResourceModifyUnsuccessfulTransfer, true); err != nil {
			s.log.Warn("ngap: modify unsuccessful-transfer forwarding to SMF failed",
				"amfUeNgapId", amfID, "pduSessionId", int(item.PDUSessionID), "err", err)
		}
	}
}
