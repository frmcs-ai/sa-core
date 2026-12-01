// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// uectxrelease.go — the NGAP side of AN Release (TS 23.502 §4.2.6,
// TS 38.413 §8.3.2/§8.3.3) plus the PDU Session Resource Setup
// Response leg of the Service Request UP re-activation (TS 23.502
// §4.2.3.2 step 11/12, TS 38.413 §8.2.1).
//
// Message flow (all message names TS 38.413):
//
//	RAN → AMF   UE CONTEXT RELEASE REQUEST   §8.3.2  (code 42, initiating)
//	AMF → SMF   UpdateSMContext upCnxState=DEACTIVATED (per PDU session)
//	AMF → RAN   UE CONTEXT RELEASE COMMAND   §8.3.3  (code 41, initiating)
//	RAN → AMF   UE CONTEXT RELEASE COMPLETE  §8.3.3  (code 41, successful)
//	            → UE enters CM-IDLE; the mobile reachable timer starts
//	              (TS 24.501 §5.3.7).
//
// The requesting RAN node may be a gNB or the N3IWF — the PDU is the
// same (the N3IWF's encoder lives at nf/n3iwf/n2/uectxrelease.go);
// every state decision lives in the gmm dispatcher (UDSF-persisted
// UECtx + the persistent TWaitUECtxRelease guard), so a pod restart
// mid-release resumes from the persisted flag.
package ngap

import (
	"context"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodeUEContextReleaseRequest identifies the NG-RAN-initiated
// UE Context Release Request elementary procedure (TS 38.413 §9.4
// Table 9.4-2 — id-UEContextReleaseRequest = 42, class 2).
const procCodeUEContextReleaseRequest = 42

// cmDispatcher is the gmm connection-management surface the AN-release
// and UP-re-activation handlers drive. *gmm.Dispatcher implements it;
// tests substitute a fake so the NGAP wire handling is testable
// without UDSF (same convention as handoverDispatcher).
type cmDispatcher interface {
	DispatchANReleaseRequested(ctx context.Context, amfUeNgapID, ranUeNgapID int64) (*gmm.ANReleaseInfo, error)
	DispatchANReleaseComplete(ctx context.Context, amfUeNgapID int64) error
	DispatchN2SetupResponse(ctx context.Context, amfUeNgapID int64, pduSessionID int, transfer []byte) error
	// DispatchN2ModifyResponse forwards one PDU session's outcome of a
	// PDU SESSION RESOURCE MODIFY RESPONSE (TS 38.413 §9.2.1.6) to the
	// SMF: the §9.3.4.4 Modify Response Transfer (failed=false) or the
	// §9.3.4.17 Modify Unsuccessful Transfer (failed=true).
	DispatchN2ModifyResponse(ctx context.Context, amfUeNgapID int64, pduSessionID int, transfer []byte, failed bool) error
}

// handleUEContextReleaseRequest processes a UE CONTEXT RELEASE REQUEST
// (TS 38.413 §8.3.2.2: "the AMF shall take it into account and it
// should normally initiate the UE Context Release procedure") from any
// RAN node — gNB over NG-C or N3IWF over its N2 leg. Sequence per
// TS 23.502 §4.2.6: persist the release + guard, deactivate each PDU
// session's user plane at the SMF (both inside the gmm dispatch), then
// answer with the UE CONTEXT RELEASE COMMAND (§8.3.3.2) on the same
// association, relaying the RAN's cause.
func (s *Server) handleUEContextReleaseRequest(ctx context.Context, conn IncomingConn, env *wire.Envelope, stream int) {
	if env.Type != wire.InitiatingMessage {
		s.log.Warn("ngap: UEContextReleaseRequest with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	if s.cmDisp == nil {
		s.log.Warn("ngap: UEContextReleaseRequest but no GMM dispatcher configured",
			"peer", conn.RemoteAddr())
		return
	}
	var req genngap.UEContextReleaseRequest
	if err := req.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: UEContextReleaseRequest decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var (
		amfID, ranID int64
		cause        *genngap.Cause
		psis         []int
	)
	for i := range req.ProtocolIEs {
		ie := &req.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				ranID = int64(*ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdCause):
			cause = ie.Value.Cause
		case int64(genngap.IdPDUSessionResourceListCxtRelReq):
			if ie.Value.PDUSessionResourceListCxtRelReq != nil {
				for _, item := range *ie.Value.PDUSessionResourceListCxtRelReq {
					psis = append(psis, int(item.PDUSessionID))
				}
			}
		}
	}
	if amfID == 0 || ranID == 0 {
		s.log.Warn("ngap: UEContextReleaseRequest missing UE NGAP IDs",
			"peer", conn.RemoteAddr())
		return
	}

	// Persist ANReleasing + arm TWaitUECtxRelease, then run the SMF
	// UP deactivations (TS 23.502 §4.2.6 step 5) — all BEFORE the
	// Release Command send (persist-before-send).
	info, err := s.cmDisp.DispatchANReleaseRequested(ctx, amfID, ranID)
	if err != nil {
		// §8.3.2.3 abnormal / unknown UE — nothing to command.
		s.log.Warn("ngap: AN release request rejected",
			"peer", conn.RemoteAddr(), "amfUeNgapId", amfID, "err", err)
		return
	}

	// UE CONTEXT RELEASE COMMAND (§8.3.3.2) back on the requesting
	// association, relaying the RAN's cause ("the AMF shall normally
	// indicate the same cause received in the UE CONTEXT RELEASE
	// REQUEST message", TS 38.413 §8.3.3.2).
	pdu, err := encodeUEContextReleaseCommandWithCause(amfID, info.RANUENGAPID, cause)
	if err != nil {
		s.log.Error("ngap: encode UEContextReleaseCommand failed", "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		// TWaitUECtxRelease expiry performs the local CM-IDLE fallback.
		s.log.Error("ngap: send UEContextReleaseCommand failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	s.log.Info("ngap: AN release — UEContextReleaseCommand sent",
		"amfUeNgapId", amfID, "ranUeNgapId", info.RANUENGAPID,
		"pduSessions", len(psis), "peer", conn.RemoteAddr())
}

// SendANReleaseCommand implements gmm.ANReleaseSignaller — the
// AMF-initiated AN release's UE CONTEXT RELEASE COMMAND (TS 23.502
// §4.2.6 step 1 alternative; TS 38.413 §8.3.3.2) toward the UE's
// serving gNB, resolved by GlobalGnbIDHex. Cause: nas/unspecified —
// the release is a core-network decision, not a radio event.
func (s *Server) SendANReleaseCommand(gnbGlobalIDHex string, amfUeNgapID, ranUeNgapID int64) error {
	nas := genngap.CauseNasUnspecified
	pdu, err := encodeUEContextReleaseCommandWithCause(amfUeNgapID, ranUeNgapID,
		&genngap.Cause{Present: genngap.CausePresentNas, Nas: &nas})
	if err != nil {
		return err
	}
	// The admin trigger may land on any replica; the serving gNB's
	// association may be owned by a peer pod — route via chokepoint.
	return s.sendToGnb(context.Background(), gnbGlobalIDHex, pdu)
}

// encodeUEContextReleaseCommandWithCause builds TS 38.413 §9.2.2.5
// with an arbitrary relayed cause (nil falls back to radioNetwork/
// unspecified). The handover paths keep their fixed-cause wrapper
// (encodeUEContextReleaseCommand in handover.go).
func encodeUEContextReleaseCommandWithCause(amfID, ranID int64, cause *genngap.Cause) ([]byte, error) {
	if cause == nil {
		cause = causeRadioNetwork(genngap.CauseRadioNetworkUnspecified)
	}
	amfUeID := genngap.AMFUENGAPID(amfID)
	ids := &genngap.UENGAPIDs{}
	if ranID != 0 {
		ids.Present = genngap.UENGAPIDsPresentUENGAPIDPair
		ids.UENGAPIDPair = &genngap.UENGAPIDPair{
			AMFUENGAPID: genngap.AMFUENGAPID(amfID),
			RANUENGAPID: genngap.RANUENGAPID(ranID),
		}
	} else {
		ids.Present = genngap.UENGAPIDsPresentAMFUENGAPID
		ids.AMFUENGAPID = &amfUeID
	}
	msg := &genngap.UEContextReleaseCommand{
		ProtocolIEs: []genngap.UEContextReleaseCommandIEsEntry{
			{
				Id: genngap.ProtocolIEID(genngap.IdUENGAPIDs), Criticality: genngap.CriticalityReject,
				Value: genngap.UEContextReleaseCommandIEsValue{
					Present: genngap.UEContextReleaseCommandIEsValuePresentUENGAPIDs, UENGAPIDs: ids,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdCause), Criticality: genngap.CriticalityIgnore,
				Value: genngap.UEContextReleaseCommandIEsValue{
					Present: genngap.UEContextReleaseCommandIEsValuePresentCause,
					Cause:   cause,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, err
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeUEContextRelease,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1 — UEContextRelease criticality=reject
		Value:         inner,
	})
}

// handlePDUSessionResourceSetupResponse processes the gNB's answer to
// a PDU SESSION RESOURCE SETUP REQUEST (TS 38.413 §8.2.1.2): each
// successfully set-up session's §9.3.4.2 Setup Response Transfer —
// carrying the gNB's fresh DL NG-U endpoint — is forwarded to the SMF
// (Nsmf_PDUSession UpdateSMContext, n2SmInfoType=PDU_RES_SETUP_RSP),
// which installs the tunnel on the UPF and flips the session to
// ACTIVATED. This is the closing leg of both PDU session establishment
// and the Service Request UP re-activation (TS 23.502 §4.2.3.2 step
// 12); on re-activation the UPF flushes its buffered DL packets down
// the new tunnel.
func (s *Server) handlePDUSessionResourceSetupResponse(ctx context.Context, conn IncomingConn, env *wire.Envelope) {
	if env.Type != wire.SuccessfulOutcome {
		s.log.Warn("ngap: PDUSessionResourceSetup with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	if s.cmDisp == nil {
		s.log.Warn("ngap: PDUSessionResourceSetupResponse but no GMM dispatcher configured",
			"peer", conn.RemoteAddr())
		return
	}
	var rsp genngap.PDUSessionResourceSetupResponse
	if err := rsp.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: PDUSessionResourceSetupResponse decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var amfID int64
	var items genngap.PDUSessionResourceSetupListSURes
	for i := range rsp.ProtocolIEs {
		ie := &rsp.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdPDUSessionResourceSetupListSURes):
			if ie.Value.PDUSessionResourceSetupListSURes != nil {
				items = *ie.Value.PDUSessionResourceSetupListSURes
			}
		case int64(genngap.IdPDUSessionResourceFailedToSetupListSURes):
			if ie.Value.PDUSessionResourceFailedToSetupListSURes != nil {
				s.log.Warn("ngap: gNB failed to set up PDU session resources",
					"peer", conn.RemoteAddr(),
					"failed", len(*ie.Value.PDUSessionResourceFailedToSetupListSURes))
			}
		}
	}
	if amfID == 0 || len(items) == 0 {
		s.log.Warn("ngap: PDUSessionResourceSetupResponse without set-up sessions",
			"peer", conn.RemoteAddr(), "amfUeNgapId", amfID)
		return
	}
	for _, item := range items {
		if err := s.cmDisp.DispatchN2SetupResponse(ctx, amfID,
			int(item.PDUSessionID), item.PDUSessionResourceSetupResponseTransfer); err != nil {
			s.log.Warn("ngap: setup response forwarding to SMF failed",
				"amfUeNgapId", amfID, "pduSessionId", int(item.PDUSessionID), "err", err)
		}
	}
}

// Compile-time checks: the concrete gmm dispatcher satisfies the
// connection-management surface this file consumes, and the server
// satisfies the gmm-side AN-release signaller.
var (
	_ cmDispatcher           = (*gmm.Dispatcher)(nil)
	_ gmm.ANReleaseSignaller = (*Server)(nil)
)
