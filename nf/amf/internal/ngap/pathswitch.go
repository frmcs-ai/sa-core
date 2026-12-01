// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pathswitch.go — the NGAP side of the Xn-based path switch
// (TS 38.413 §8.4.4, TS 23.502 §4.9.1.2). The UE moved gNB→gNB
// directly over Xn; the TARGET gNB establishes the UE-associated N2
// connection with a PATH SWITCH REQUEST and asks the 5GC to move each
// PDU session's DL NG-U termination point to itself.
//
// Message flow (all message names TS 38.413):
//
//	target → AMF   PATH SWITCH REQUEST              §8.4.4  (code 25, initiating)
//	AMF → SMF      UpdateSMContext with the target DL tunnel (per PDU session)
//	AMF → target   PATH SWITCH REQUEST ACKNOWLEDGE  §8.4.4.2 (code 25, successful)
//	           or  PATH SWITCH REQUEST FAILURE      §8.4.4.3 (code 25, unsuccessful)
//
// No AMF-side guard timer exists for this procedure — §8.4.4 defines
// none (the request is answered synchronously in-handler); the only
// persisted transition is the serving-gNB switch in the gmm layer,
// written before any I/O.
package ngap

import (
	"context"
	"errors"
	"fmt"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// procCodePathSwitchRequest identifies the Path Switch Request
// elementary procedure (TS 38.413 §9.4 Table 9.4-1 —
// id-PathSwitchRequest = 25, criticality reject).
const procCodePathSwitchRequest = 25

// pathSwitchDispatcher is the gmm surface the path-switch handler
// drives. *gmm.Dispatcher implements it; tests substitute a fake so
// the NGAP wire handling is testable without UDSF (same convention as
// handoverDispatcher).
type pathSwitchDispatcher interface {
	DispatchPathSwitchRequest(ctx context.Context, amfUeNgapID, newRanUeNgapID int64, targetGnbIDHex string, sessions []gmm.PSSwitchSession) (*gmm.PathSwitchResult, error)
}

// handlePathSwitchRequest processes a PATH SWITCH REQUEST from the
// (new) serving gNB (TS 38.413 §8.4.4.2): decode, reject duplicate
// PDU Session IDs (§8.4.4.4), convert each §9.3.4.8 transfer to the
// SMF's §9.3.4.2 shape, run the gmm switch + SMF updates, then answer
// PATH SWITCH REQUEST ACKNOWLEDGE — or PATH SWITCH REQUEST FAILURE
// when the UE is unknown / the switch is refused / no session could
// be switched (§8.4.4.3).
func (s *Server) handlePathSwitchRequest(ctx context.Context, conn IncomingConn, env *wire.Envelope, stream int) {
	if env.Type != wire.InitiatingMessage {
		s.log.Warn("ngap: PathSwitchRequest with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	if s.psDisp == nil {
		s.log.Warn("ngap: PathSwitchRequest but no GMM dispatcher configured",
			"peer", conn.RemoteAddr())
		return
	}
	var req genngap.PathSwitchRequest
	if err := req.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: PathSwitchRequest decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}

	var (
		ranID, srcAMFID int64
		toSwitch        genngap.PDUSessionResourceToBeSwitchedDLList
		uli             gmm.ULIParams
	)
	for i := range req.ProtocolIEs {
		ie := &req.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				ranID = int64(*ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdSourceAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				srcAMFID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdPDUSessionResourceToBeSwitchedDLList):
			if ie.Value.PDUSessionResourceToBeSwitchedDLList != nil {
				toSwitch = *ie.Value.PDUSessionResourceToBeSwitchedDLList
			}
		case int64(genngap.IdUserLocationInformation):
			// Mandatory on PATH SWITCH REQUEST (TS 38.413 §9.2.3.8) —
			// the UE's cell under the new gNB; persisted after the
			// switch below.
			uli, _ = parseULINR(ie.Value.UserLocationInformation)
		}
	}
	if ranID == 0 || srcAMFID == 0 {
		// Without the UE-ID pair no failure message can be addressed.
		s.log.Warn("ngap: PathSwitchRequest missing UE NGAP IDs", "peer", conn.RemoteAddr())
		return
	}
	if len(toSwitch) == 0 {
		s.sendPathSwitchRequestFailure(conn, stream, srcAMFID, ranID, nil,
			causeProtocol(genngap.CauseProtocolAbstractSyntaxErrorReject))
		return
	}

	// §8.4.4.4 abnormal: several PDU Session ID IEs set to the same
	// value ⇒ PATH SWITCH REQUEST FAILURE (the AMF generates the
	// per-session Path Switch Request Unsuccessful Transfer IE).
	psis := make([]int, 0, len(toSwitch))
	seen := make(map[int]bool, len(toSwitch))
	dup := false
	for _, item := range toSwitch {
		psi := int(item.PDUSessionID)
		if seen[psi] {
			dup = true
		}
		seen[psi] = true
		psis = append(psis, psi)
	}
	if dup {
		s.sendPathSwitchRequestFailure(conn, stream, srcAMFID, ranID, psis,
			causeRadioNetwork(genngap.CauseRadioNetworkMultiplePDUSessionIDInstances))
		return
	}

	// Re-encode each §9.3.4.8 Path Switch Request Transfer (target DL
	// tunnel + accepted QoS flows) as a §9.3.4.2 Setup Response
	// Transfer — the N2 SM shape this repo's SMF accepts (same
	// conversion pattern as convertAckTransferToSetupResponse). A
	// failed conversion leaves N2SmInfo nil; the gmm layer reports the
	// session as not switched.
	sessions := make([]gmm.PSSwitchSession, 0, len(toSwitch))
	for _, item := range toSwitch {
		n2, err := convertPathSwitchTransferToSetupResponse(item.PathSwitchRequestTransfer)
		if err != nil {
			s.log.Warn("ngap: path switch transfer conversion failed — session excluded from SMF update",
				"pduSessionId", int(item.PDUSessionID), "err", err)
			n2 = nil
		}
		sessions = append(sessions, gmm.PSSwitchSession{
			PDUSessionID: int(item.PDUSessionID),
			N2SmInfo:     n2,
		})
	}

	targetHex := s.GnbGlobalIDHex(conn.RemoteAddr())
	res, err := s.psDisp.DispatchPathSwitchRequest(ctx, srcAMFID, ranID, targetHex, sessions)
	if err != nil {
		cause := causeRadioNetwork(genngap.CauseRadioNetworkUnspecified)
		if errors.Is(err, state.ErrNotFound) {
			// §9.3.1.2 — the source AMF-UE-NGAP-ID resolves to no UE.
			cause = causeRadioNetwork(genngap.CauseRadioNetworkUnknownLocalUENGAPID)
		}
		s.log.Warn("ngap: path switch refused",
			"peer", conn.RemoteAddr(), "amfUeNgapId", srcAMFID, "err", err)
		s.sendPathSwitchRequestFailure(conn, stream, srcAMFID, ranID, psis, cause)
		return
	}
	if len(res.Switched) == 0 {
		// "If the 5GC fails to switch the downlink termination point
		// ... for all PDU session resources, the AMF shall send the
		// PATH SWITCH REQUEST FAILURE message" (§8.4.4.3).
		s.log.Warn("ngap: path switch failed for every PDU session",
			"peer", conn.RemoteAddr(), "amfUeNgapId", srcAMFID)
		s.sendPathSwitchRequestFailure(conn, stream, srcAMFID, ranID, res.Released,
			causeRadioNetwork(genngap.CauseRadioNetworkUnspecified))
		return
	}

	// The UE's live association is now the target's (this conn).
	s.rememberUEConn(srcAMFID, conn, stream)

	// Persist the reported cell (TS 38.413 §9.3.1.16) — best-effort,
	// after the switch persisted so a failure never rolls it back.
	if !uli.Empty() && s.gmmDisp != nil {
		if err := s.gmmDisp.DispatchULIUpdate(ctx, srcAMFID, uli); err != nil {
			s.log.Warn("ngap: ULI update failed (continuing)", "amfUeNgapId", srcAMFID, "err", err)
		}
	}

	pdu, err := encodePathSwitchRequestAcknowledge(srcAMFID, ranID, res)
	if err != nil {
		s.log.Error("ngap: encode PathSwitchRequestAcknowledge failed", "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		s.log.Error("ngap: send PathSwitchRequestAcknowledge failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	s.log.Info("ngap: path switch complete — UE switched to new gNB",
		"amfUeNgapId", srcAMFID, "ranUeNgapId", ranID, "gnb", targetHex,
		"switched", len(res.Switched), "released", len(res.Released))
}

// convertPathSwitchTransferToSetupResponse re-encodes the target's
// Path Switch Request Transfer (TS 38.413 §9.3.4.8 — DL NG-U UP TNL
// Information + QoS Flow Accepted List) as a PDU Session Resource
// Setup Response Transfer (§9.3.4.2), the shape this repo's SMF
// accepts on Nsmf_PDUSession UpdateSMContext. The DL endpoint the SMF
// installs on the UPF is the new gNB's — the actual N3 path switch.
func convertPathSwitchTransferToSetupResponse(blob []byte) ([]byte, error) {
	var tr genngap.PathSwitchRequestTransfer
	if err := tr.UnmarshalAPER(blob); err != nil {
		return nil, fmt.Errorf("ngap: decode PathSwitchRequestTransfer: %w", err)
	}
	var flows genngap.AssociatedQosFlowList
	for _, f := range tr.QosFlowAcceptedList {
		flows = append(flows, genngap.AssociatedQosFlowItem{QosFlowIdentifier: f.QosFlowIdentifier})
	}
	if len(flows) == 0 {
		return nil, errors.New("ngap: path switch transfer has no QoS flows")
	}
	resp := &genngap.PDUSessionResourceSetupResponseTransfer{
		DLQosFlowPerTNLInformation: genngap.QosFlowPerTNLInformation{
			UPTransportLayerInformation: tr.DLNGUUPTNLInformation,
			AssociatedQosFlowList:       flows,
		},
	}
	return resp.MarshalAPER()
}

// encodePathSwitchRequestAcknowledge builds TS 38.413 §9.2.3.9 with
// the mandatory IEs: AMF UE NGAP ID, RAN UE NGAP ID, Security Context
// (the fresh {NH, NCC} pair, TS 33.501 §6.9.2.3.3), PDU Session
// Resource Switched List (each item's §9.3.4.9 Path Switch Request
// Acknowledge Transfer is the empty all-optional SEQUENCE — the UL
// NG-U endpoint on the UPF is unchanged, and per §8.4.4.2 an absent
// UL NG-U UP TNL Information IE means the NG-RAN node keeps using its
// current uplink termination point), and Allowed NSSAI (from the
// persisted NSSF answer, defaulting like the handover's
// allowedNSSAIFor). Sessions that could not be switched are reported
// in the optional PDU Session Resource Released List with a §9.3.4.20
// unsuccessful transfer.
func encodePathSwitchRequestAcknowledge(amfID, ranID int64, res *gmm.PathSwitchResult) ([]byte, error) {
	if len(res.NH) != 32 {
		return nil, fmt.Errorf("ngap: NH len=%d, want 32", len(res.NH))
	}
	msg := &genngap.PathSwitchRequestAcknowledge{}
	add := func(id int64, crit genngap.Criticality, v genngap.PathSwitchRequestAcknowledgeIEsValue) {
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.PathSwitchRequestAcknowledgeIEsEntry{
			Id: genngap.ProtocolIEID(id), Criticality: crit, Value: v,
		})
	}
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(ranID)
	add(genngap.IdAMFUENGAPID, genngap.CriticalityIgnore, genngap.PathSwitchRequestAcknowledgeIEsValue{
		Present: genngap.PathSwitchRequestAcknowledgeIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
	})
	add(genngap.IdRANUENGAPID, genngap.CriticalityIgnore, genngap.PathSwitchRequestAcknowledgeIEsValue{
		Present: genngap.PathSwitchRequestAcknowledgeIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
	})
	secCtx := &genngap.SecurityContext{
		NextHopChainingCount: genngap.NextHopChainingCount(res.NCC),
		NextHopNH:            genngap.SecurityKey(asnruntime.BitString{Bytes: append([]byte(nil), res.NH...), BitLength: 256}),
	}
	add(genngap.IdSecurityContext, genngap.CriticalityReject, genngap.PathSwitchRequestAcknowledgeIEsValue{
		Present: genngap.PathSwitchRequestAcknowledgeIEsValuePresentSecurityContext, SecurityContext: secCtx,
	})

	emptyTransfer, err := (&genngap.PathSwitchRequestAcknowledgeTransfer{}).MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal PathSwitchRequestAcknowledgeTransfer: %w", err)
	}
	var switched genngap.PDUSessionResourceSwitchedList
	for _, psi := range res.Switched {
		switched = append(switched, genngap.PDUSessionResourceSwitchedItem{
			PDUSessionID:                         genngap.PDUSessionID(psi),
			PathSwitchRequestAcknowledgeTransfer: append([]byte(nil), emptyTransfer...),
		})
	}
	add(genngap.IdPDUSessionResourceSwitchedList, genngap.CriticalityIgnore, genngap.PathSwitchRequestAcknowledgeIEsValue{
		Present:                        genngap.PathSwitchRequestAcknowledgeIEsValuePresentPDUSessionResourceSwitchedList,
		PDUSessionResourceSwitchedList: &switched,
	})
	if len(res.Released) > 0 {
		unsucc, err := marshalPathSwitchUnsuccessfulTransfer()
		if err != nil {
			return nil, err
		}
		var released genngap.PDUSessionResourceReleasedListPSAck
		for _, psi := range res.Released {
			released = append(released, genngap.PDUSessionResourceReleasedItemPSAck{
				PDUSessionID:                          genngap.PDUSessionID(psi),
				PathSwitchRequestUnsuccessfulTransfer: append([]byte(nil), unsucc...),
			})
		}
		add(genngap.IdPDUSessionResourceReleasedListPSAck, genngap.CriticalityIgnore, genngap.PathSwitchRequestAcknowledgeIEsValue{
			Present:                             genngap.PathSwitchRequestAcknowledgeIEsValuePresentPDUSessionResourceReleasedListPSAck,
			PDUSessionResourceReleasedListPSAck: &released,
		})
	}

	allowed := allowedNSSAIFor(&gmm.HandoverRequiredResult{AllowedNssaiJSON: res.AllowedNssaiJSON})
	add(genngap.IdAllowedNSSAI, genngap.CriticalityReject, genngap.PathSwitchRequestAcknowledgeIEsValue{
		Present: genngap.PathSwitchRequestAcknowledgeIEsValuePresentAllowedNSSAI, AllowedNSSAI: &allowed,
	})

	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal PathSwitchRequestAcknowledge: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: procCodePathSwitchRequest,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1 — PathSwitchRequest criticality=reject
		Value:         inner,
	})
}

// marshalPathSwitchUnsuccessfulTransfer builds the §9.3.4.20 Path
// Switch Request Unsuccessful Transfer with cause radioNetwork/
// unspecified — the per-session cause for sessions the 5GC could not
// switch.
func marshalPathSwitchUnsuccessfulTransfer() ([]byte, error) {
	v := genngap.CauseRadioNetworkUnspecified
	blob, err := (&genngap.PathSwitchRequestUnsuccessfulTransfer{
		Cause: genngap.Cause{Present: genngap.CausePresentRadioNetwork, RadioNetwork: &v},
	}).MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal PathSwitchRequestUnsuccessfulTransfer: %w", err)
	}
	return blob, nil
}

// sendPathSwitchRequestFailure emits TS 38.413 §9.2.3.10: AMF UE NGAP
// ID + RAN UE NGAP ID + the mandatory PDU Session Resource Released
// List, each item carrying the §9.3.4.20 unsuccessful transfer with
// the given cause.
func (s *Server) sendPathSwitchRequestFailure(conn IncomingConn, stream int, amfID, ranID int64, psis []int, cause *genngap.Cause) {
	pdu, err := encodePathSwitchRequestFailure(amfID, ranID, psis, cause)
	if err != nil {
		s.log.Error("ngap: encode PathSwitchRequestFailure failed", "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		s.log.Error("ngap: send PathSwitchRequestFailure failed",
			"peer", conn.RemoteAddr(), "err", err)
	}
}

func encodePathSwitchRequestFailure(amfID, ranID int64, psis []int, cause *genngap.Cause) ([]byte, error) {
	if cause == nil {
		cause = causeProtocol(genngap.CauseProtocolUnspecified)
	}
	unsucc, err := (&genngap.PathSwitchRequestUnsuccessfulTransfer{Cause: *cause}).MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal PathSwitchRequestUnsuccessfulTransfer: %w", err)
	}
	msg := &genngap.PathSwitchRequestFailure{}
	add := func(id int64, crit genngap.Criticality, v genngap.PathSwitchRequestFailureIEsValue) {
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.PathSwitchRequestFailureIEsEntry{
			Id: genngap.ProtocolIEID(id), Criticality: crit, Value: v,
		})
	}
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(ranID)
	add(genngap.IdAMFUENGAPID, genngap.CriticalityIgnore, genngap.PathSwitchRequestFailureIEsValue{
		Present: genngap.PathSwitchRequestFailureIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
	})
	add(genngap.IdRANUENGAPID, genngap.CriticalityIgnore, genngap.PathSwitchRequestFailureIEsValue{
		Present: genngap.PathSwitchRequestFailureIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
	})
	// The released list is mandatory (§9.2.3.10, presence M range 1);
	// with no decodable session list the failure still needs one item
	// slot per listed session. An empty psis list (undecodable request)
	// is tolerated by emitting no list — honest deviation, logged by
	// the caller, preferable to inventing a session ID.
	if len(psis) > 0 {
		var released genngap.PDUSessionResourceReleasedListPSFail
		for _, psi := range psis {
			released = append(released, genngap.PDUSessionResourceReleasedItemPSFail{
				PDUSessionID:                          genngap.PDUSessionID(psi),
				PathSwitchRequestUnsuccessfulTransfer: append([]byte(nil), unsucc...),
			})
		}
		add(genngap.IdPDUSessionResourceReleasedListPSFail, genngap.CriticalityIgnore, genngap.PathSwitchRequestFailureIEsValue{
			Present:                              genngap.PathSwitchRequestFailureIEsValuePresentPDUSessionResourceReleasedListPSFail,
			PDUSessionResourceReleasedListPSFail: &released,
		})
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal PathSwitchRequestFailure: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.UnsuccessfulOutcome,
		ProcedureCode: procCodePathSwitchRequest,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1 — PathSwitchRequest criticality=reject
		Value:         inner,
	})
}

// Compile-time check: the concrete gmm dispatcher satisfies the
// path-switch surface this file consumes.
var _ pathSwitchDispatcher = (*gmm.Dispatcher)(nil)
