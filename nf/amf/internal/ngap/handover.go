// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// handover.go — the NGAP side of inter-gNB (intra-AMF) N2 handover
// (TS 38.413 §8.4, TS 23.502 §4.9.1.3). This layer decodes/encodes
// the wire PDUs and routes them between the source and target gNB
// associations; every state decision lives in the gmm dispatcher
// (UDSF-persisted UECtx + persistent guard timers), so a pod restart
// mid-handover resumes from the persisted phase.
//
// Message flow (all message names TS 38.413):
//
//	source → AMF   HANDOVER REQUIRED             §8.4.1  (code 12, initiating)
//	AMF → target   HANDOVER REQUEST              §8.4.2  (code 13, initiating)
//	target → AMF   HANDOVER REQUEST ACKNOWLEDGE  §8.4.2  (code 13, successful)
//	AMF → source   HANDOVER COMMAND              §8.4.1  (code 12, successful)
//	source → AMF   UPLINK RAN STATUS TRANSFER    §8.4.6  (code 49) — relayed as
//	AMF → target   DOWNLINK RAN STATUS TRANSFER  §8.4.7  (code 7)
//	target → AMF   HANDOVER NOTIFY               §8.4.3  (code 11)
//	AMF → source   UE CONTEXT RELEASE COMMAND    §8.3.3  (code 41, initiating)
//	source → AMF   UE CONTEXT RELEASE COMPLETE   §8.3.3  (code 41, successful)
//
// Failure paths: HANDOVER FAILURE (code 13, unsuccessful) and
// HANDOVER CANCEL (code 10) → HANDOVER PREPARATION FAILURE /
// HANDOVER CANCEL ACKNOWLEDGE + target-side UE Context Release.
package ngap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Elementary-procedure codes (TS 38.413 §9.4 Table 9.4-1).
const (
	procCodeHandoverCancel             = 10 // Handover Cancellation (§8.4.5)
	procCodeHandoverNotification       = 11 // Handover Notification (§8.4.3)
	procCodeHandoverPreparation        = 12 // Handover Preparation (§8.4.1)
	procCodeHandoverResourceAllocation = 13 // Handover Resource Allocation (§8.4.2)
	procCodeUEContextRelease           = 41 // UE Context Release, AMF initiated (§8.3.3)
	procCodeUplinkRANStatusTransfer    = 49 // Uplink RAN Status Transfer (§8.4.6)
	procCodeDownlinkRANStatusTransfer  = 7  // Downlink RAN Status Transfer (§8.4.7)
)

// handoverDispatcher is the gmm surface the handover handlers drive.
// *gmm.Dispatcher implements it; tests substitute a fake so the NGAP
// wire handling is testable without UDSF.
type handoverDispatcher interface {
	DispatchHandoverRequired(ctx context.Context, amfUeNgapID, ranUeNgapID int64, sourceGnbIDHex, targetGnbIDHex string, sourceToTarget []byte, pduSessionIDs []int) (*gmm.HandoverRequiredResult, error)
	DispatchHandoverRequestAck(ctx context.Context, amfUeNgapID, targetRanUeNgapID int64, targetGnbIDHex string, admitted []gmm.HOAdmittedSession) (*gmm.HandoverPeerInfo, error)
	DispatchHandoverFailure(ctx context.Context, amfUeNgapID int64) (*gmm.HandoverPeerInfo, error)
	DispatchHandoverNotify(ctx context.Context, amfUeNgapID, targetRanUeNgapID int64, targetGnbIDHex string) (*gmm.HandoverPeerInfo, error)
	DispatchHandoverCancel(ctx context.Context, amfUeNgapID, ranUeNgapID int64, sourceGnbIDHex string) (*gmm.HandoverPeerInfo, error)
	DispatchHandoverSourceReleased(ctx context.Context, amfUeNgapID int64) error
	LookupHandoverRelay(ctx context.Context, amfUeNgapID int64) (*gmm.HandoverPeerInfo, error)
}

// gnbGetter validates a handover target against the authoritative
// per-gNB records in UDSF (*GnbStore implements it).
type gnbGetter interface {
	Get(ctx context.Context, globalGnbIDHex string) (*GnbContext, error)
}

// lookupGnbConnByID resolves a gNB's live association on this pod
// from its GlobalGnbIDHex. Connections are pod-local; a known gNB
// associated with a peer replica is reached through the sendToGnb
// chokepoint (forward.go), which falls back to the UDSF ownership
// registry when this lookup misses.
func (s *Server) lookupGnbConnByID(gnbGlobalIDHex string) (gnbAssoc, bool) {
	if gnbGlobalIDHex == "" {
		return gnbAssoc{}, false
	}
	var peer string
	s.gnbByPeerMu.RLock()
	for p, id := range s.gnbByPeer {
		if id == gnbGlobalIDHex {
			peer = p
			break
		}
	}
	s.gnbByPeerMu.RUnlock()
	if peer == "" {
		return gnbAssoc{}, false
	}
	s.gnbConnMu.RLock()
	a, ok := s.gnbConn[peer]
	s.gnbConnMu.RUnlock()
	return a, ok
}

// --- inbound handlers ---

// handleHandoverRequired processes a HANDOVER REQUIRED from the source
// gNB (TS 38.413 §8.4.1.2): validate the target, persist the
// preparation (gmm arms THandoverPrep), then send the HANDOVER REQUEST
// to the target (§8.4.2.2). Rejections go back as HANDOVER PREPARATION
// FAILURE (§8.4.1.3) with a spec cause.
func (s *Server) handleHandoverRequired(ctx context.Context, conn IncomingConn, env *wire.Envelope, stream int) {
	if env.Type != wire.InitiatingMessage {
		s.log.Warn("ngap: HandoverPreparation with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	var req genngap.HandoverRequired
	if err := req.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: HandoverRequired decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}

	var (
		amfID, ranID int64
		hoType       *genngap.HandoverType
		cause        *genngap.Cause
		targetID     *genngap.TargetID
		psis         []int
		container    []byte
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
		case int64(genngap.IdHandoverType):
			hoType = ie.Value.HandoverType
		case int64(genngap.IdCause):
			cause = ie.Value.Cause
		case int64(genngap.IdTargetID):
			targetID = ie.Value.TargetID
		case int64(genngap.IdPDUSessionResourceListHORqd):
			if ie.Value.PDUSessionResourceListHORqd != nil {
				for _, item := range *ie.Value.PDUSessionResourceListHORqd {
					psis = append(psis, int(item.PDUSessionID))
				}
			}
		case int64(genngap.IdSourceToTargetTransparentContainer):
			if ie.Value.SourceToTargetTransparentContainer != nil {
				container = []byte(*ie.Value.SourceToTargetTransparentContainer)
			}
		}
	}
	if amfID == 0 || ranID == 0 {
		s.log.Warn("ngap: HandoverRequired missing UE NGAP IDs", "peer", conn.RemoteAddr())
		return
	}
	if hoType != nil && *hoType != genngap.HandoverTypeIntra5gs {
		// Only intra-5GS handover is in scope; inter-system variants
		// (5GS↔EPS/UTRAN) need an AMF↔MME path this core doesn't have.
		s.sendHandoverPreparationFailure(conn, stream, amfID, ranID,
			causeRadioNetwork(genngap.CauseRadioNetworkHoTargetNotAllowed))
		return
	}

	sourceHex := s.GnbGlobalIDHex(conn.RemoteAddr())
	targetHex := targetGnbIDHexFromTargetID(targetID)
	if targetHex == "" || targetHex == sourceHex {
		// §8.4.1 abnormal: the AMF cannot resolve the Target ID —
		// cause radioNetwork/unknown-targetID (TS 38.413 §9.3.1.2).
		s.log.Warn("ngap: HandoverRequired with unresolvable target",
			"peer", conn.RemoteAddr(), "target", targetHex)
		s.sendHandoverPreparationFailure(conn, stream, amfID, ranID,
			causeRadioNetwork(genngap.CauseRadioNetworkUnknownTargetID))
		return
	}
	// The target must be a gNB this AMF set knows — the authoritative
	// record is the UDSF gnb-ctx written at NG Setup.
	if s.gnbGet == nil {
		s.log.Warn("ngap: HandoverRequired but no gNB store wired")
		return
	}
	targetRec, err := s.gnbGet.Get(ctx, targetHex)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			s.sendHandoverPreparationFailure(conn, stream, amfID, ranID,
				causeRadioNetwork(genngap.CauseRadioNetworkUnknownTargetID))
			return
		}
		s.log.Error("ngap: target gNB lookup failed", "target", targetHex, "err", err)
		s.sendHandoverPreparationFailure(conn, stream, amfID, ranID,
			causeMisc(genngap.CauseMiscUnspecified))
		return
	}
	// The target must be routable: a live association on THIS pod, or —
	// when cross-pod N2 forwarding is configured (forward.go,
	// implementation architecture) — a fresh ownership advertisement
	// from a peer pod in the UDSF record. Checked BEFORE any state is
	// persisted, same ordering as the legacy pod-local-only check.
	// Unroutable (forwarding unconfigured, or the owner is stale/self)
	// keeps the legacy reject: transport/transport-resource-unavailable.
	if _, local := s.lookupGnbConnByID(targetHex); !local && !s.canForwardTo(targetRec) {
		s.log.Warn("ngap: handover target known but unreachable (no local association, no fresh peer owner)",
			"target", targetHex, "owner", targetRec.OwnerAddr)
		s.sendHandoverPreparationFailure(conn, stream, amfID, ranID,
			causeTransport(genngap.CauseTransportTransportResourceUnavailable))
		return
	}

	if s.hoDisp == nil {
		s.log.Warn("ngap: HandoverRequired received but no GMM dispatcher configured",
			"peer", conn.RemoteAddr())
		return
	}
	// Persist PREPARING + arm THandoverPrep BEFORE any I/O toward the
	// target (persist-before-send, same ordering as the CUC path).
	res, err := s.hoDisp.DispatchHandoverRequired(ctx, amfID, ranID, sourceHex, targetHex, container, psis)
	if err != nil {
		s.log.Warn("ngap: handover preparation rejected",
			"peer", conn.RemoteAddr(), "amfUeNgapId", amfID, "err", err)
		s.sendHandoverPreparationFailure(conn, stream, amfID, ranID,
			causeRadioNetwork(genngap.CauseRadioNetworkUnspecified))
		return
	}

	pdu, err := s.encodeHandoverRequest(amfID, cause, container, res)
	if err != nil {
		s.log.Error("ngap: encode HandoverRequest failed", "err", err)
		s.abortPreparation(ctx, conn, stream, amfID, ranID)
		return
	}
	if err := s.sendToGnb(ctx, targetHex, pdu); err != nil {
		s.log.Error("ngap: send HandoverRequest to target failed",
			"target", targetHex, "err", err)
		s.abortPreparation(ctx, conn, stream, amfID, ranID)
		return
	}
	s.log.Info("ngap: HandoverRequest sent to target",
		"amfUeNgapId", amfID, "source", sourceHex, "target", targetHex,
		"pduSessions", len(res.Sessions))
}

// abortPreparation rolls back a persisted preparation after a failed
// send toward the target and tells the source (TS 38.413 §8.4.1.3).
func (s *Server) abortPreparation(ctx context.Context, sourceConn IncomingConn, stream int, amfID, ranID int64) {
	if _, err := s.hoDisp.DispatchHandoverFailure(ctx, amfID); err != nil {
		s.log.Warn("ngap: handover abort persist failed", "amfUeNgapId", amfID, "err", err)
	}
	s.sendHandoverPreparationFailure(sourceConn, stream, amfID, ranID,
		causeTransport(genngap.CauseTransportTransportResourceUnavailable))
}

// handleHandoverResourceAllocation processes the target's answer to
// the HANDOVER REQUEST: the ACKNOWLEDGE flips the UE to EXECUTING and
// triggers the HANDOVER COMMAND toward the source (TS 38.413
// §8.4.1.2); a HANDOVER FAILURE aborts the preparation (§8.4.2.3).
func (s *Server) handleHandoverResourceAllocation(ctx context.Context, conn IncomingConn, env *wire.Envelope, stream int) {
	if s.hoDisp == nil {
		s.log.Warn("ngap: HandoverResourceAllocation but no GMM dispatcher configured")
		return
	}
	targetHex := s.GnbGlobalIDHex(conn.RemoteAddr())
	switch env.Type {
	case wire.SuccessfulOutcome:
		s.handleHandoverRequestAck(ctx, conn, env, targetHex)
	case wire.UnsuccessfulOutcome:
		s.handleHandoverFailure(ctx, conn, env)
	default:
		s.log.Warn("ngap: HandoverResourceAllocation with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
	}
}

func (s *Server) handleHandoverRequestAck(ctx context.Context, conn IncomingConn, env *wire.Envelope, targetHex string) {
	var ack genngap.HandoverRequestAcknowledge
	if err := ack.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: HandoverRequestAcknowledge decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var (
		amfID, targetRanID int64
		admitted           []gmm.HOAdmittedSession
		t2sContainer       []byte
	)
	for i := range ack.ProtocolIEs {
		ie := &ack.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				targetRanID = int64(*ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdPDUSessionResourceAdmittedList):
			if ie.Value.PDUSessionResourceAdmittedList != nil {
				for _, item := range *ie.Value.PDUSessionResourceAdmittedList {
					// Re-encode the target's §9.3.4.11 ack transfer as a
					// §9.3.4.2 setup response transfer — the shape the
					// SMF's modify surface accepts (see gmm/handover.go).
					n2, err := convertAckTransferToSetupResponse(item.HandoverRequestAcknowledgeTransfer)
					if err != nil {
						s.log.Warn("ngap: ack transfer conversion failed — session excluded from SMF update",
							"pduSessionId", int(item.PDUSessionID), "err", err)
						n2 = nil
					}
					admitted = append(admitted, gmm.HOAdmittedSession{
						PDUSessionID: int(item.PDUSessionID),
						N2SmInfo:     n2,
					})
				}
			}
		case int64(genngap.IdTargetToSourceTransparentContainer):
			if ie.Value.TargetToSourceTransparentContainer != nil {
				t2sContainer = []byte(*ie.Value.TargetToSourceTransparentContainer)
			}
		}
	}
	if amfID == 0 {
		s.log.Warn("ngap: HandoverRequestAcknowledge missing AMF-UE-NGAP-ID",
			"peer", conn.RemoteAddr())
		return
	}

	// Persist EXECUTING (cancel THandoverPrep, arm TRelocOverall)
	// BEFORE the Handover Command send.
	peer, err := s.hoDisp.DispatchHandoverRequestAck(ctx, amfID, targetRanID, targetHex, admitted)
	if err != nil {
		s.log.Warn("ngap: HandoverRequestAcknowledge dispatch failed",
			"amfUeNgapId", amfID, "err", err)
		return
	}

	pdu, err := encodeHandoverCommand(amfID, peer.SourceRANUENGAPID, admitted, t2sContainer)
	if err != nil {
		s.log.Error("ngap: encode HandoverCommand failed", "err", err)
		return
	}
	// The source gNB may be associated with a peer pod (this Ack landed
	// on the pod owning the TARGET); the chokepoint routes either way.
	// Unreachable source (association gone mid-handover, everywhere) —
	// TRelocOverall will clean up; nothing to command.
	if err := s.sendToGnb(ctx, peer.SourceGnbIDHex, pdu); err != nil {
		s.log.Warn("ngap: send HandoverCommand to source failed",
			"amfUeNgapId", amfID, "source", peer.SourceGnbIDHex, "err", err)
		return
	}
	s.log.Info("ngap: HandoverCommand sent to source",
		"amfUeNgapId", amfID, "source", peer.SourceGnbIDHex,
		"targetRanUeNgapId", targetRanID, "admitted", len(admitted))
}

func (s *Server) handleHandoverFailure(ctx context.Context, conn IncomingConn, env *wire.Envelope) {
	var hf genngap.HandoverFailure
	if err := hf.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: HandoverFailure decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var amfID int64
	var cause *genngap.Cause
	for i := range hf.ProtocolIEs {
		ie := &hf.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdCause):
			cause = ie.Value.Cause
		}
	}
	if amfID == 0 {
		s.log.Warn("ngap: HandoverFailure missing AMF-UE-NGAP-ID", "peer", conn.RemoteAddr())
		return
	}
	peer, err := s.hoDisp.DispatchHandoverFailure(ctx, amfID)
	if err != nil {
		s.log.Warn("ngap: HandoverFailure dispatch failed", "amfUeNgapId", amfID, "err", err)
		return
	}
	if cause == nil {
		cause = causeProtocol(genngap.CauseProtocolUnspecified)
	}
	pdu, err := encodeHandoverPreparationFailure(amfID, peer.SourceRANUENGAPID, cause)
	if err != nil {
		s.log.Error("ngap: encode HandoverPreparationFailure failed", "err", err)
		return
	}
	// Source may live on a peer pod (the failure landed on the target's
	// owner) — the chokepoint routes either way.
	if err := s.sendToGnb(ctx, peer.SourceGnbIDHex, pdu); err != nil {
		s.log.Warn("ngap: source gNB unreachable; HandoverPreparationFailure not relayed",
			"amfUeNgapId", amfID, "source", peer.SourceGnbIDHex, "err", err)
		return
	}
	s.log.Info("ngap: handover aborted on target HandoverFailure — source notified",
		"amfUeNgapId", amfID, "source", peer.SourceGnbIDHex)
}

// handleHandoverNotify processes HANDOVER NOTIFY from the target
// (TS 38.413 §8.4.3.2): the gmm layer switches the UECtx to the
// target, runs the SMF updates (TS 23.502 §4.9.1.3.3 step 7), and this
// layer rebinds the UE's live association and releases the source-side
// context (§8.3.3.2, guarded by TWaitUECtxRelease).
func (s *Server) handleHandoverNotify(ctx context.Context, conn IncomingConn, env *wire.Envelope, stream int) {
	if env.Type != wire.InitiatingMessage {
		s.log.Warn("ngap: HandoverNotify with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	if s.hoDisp == nil {
		s.log.Warn("ngap: HandoverNotify but no GMM dispatcher configured")
		return
	}
	var hn genngap.HandoverNotify
	if err := hn.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: HandoverNotify decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var amfID, ranID int64
	var uli gmm.ULIParams
	for i := range hn.ProtocolIEs {
		ie := &hn.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				ranID = int64(*ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdUserLocationInformation):
			// Mandatory on HANDOVER NOTIFY (TS 38.413 §9.2.3.7) — the
			// UE's cell in the target; persisted below.
			uli, _ = parseULINR(ie.Value.UserLocationInformation)
		}
	}
	if amfID == 0 || ranID == 0 {
		s.log.Warn("ngap: HandoverNotify missing UE NGAP IDs", "peer", conn.RemoteAddr())
		return
	}

	targetHex := s.GnbGlobalIDHex(conn.RemoteAddr())
	peer, err := s.hoDisp.DispatchHandoverNotify(ctx, amfID, ranID, targetHex)
	if err != nil {
		s.log.Warn("ngap: HandoverNotify dispatch failed", "amfUeNgapId", amfID, "err", err)
		return
	}
	// The UE's live association is now the target's.
	s.rememberUEConn(amfID, conn, stream)

	// Persist the target cell (TS 38.413 §9.3.1.16) — best-effort,
	// after the switch persisted so a failure never rolls it back.
	if !uli.Empty() && s.gmmDisp != nil {
		if err := s.gmmDisp.DispatchULIUpdate(ctx, amfID, uli); err != nil {
			s.log.Warn("ngap: ULI update failed (continuing)", "amfUeNgapId", amfID, "err", err)
		}
	}

	// Release the source-side context (TS 38.413 §8.3.3.2). Cause:
	// radioNetwork/successful-handover.
	if err := s.SendUEContextReleaseCommand(peer.SourceGnbIDHex, amfID, peer.SourceRANUENGAPID, false); err != nil {
		// TWaitUECtxRelease expiry performs the local cleanup.
		s.log.Warn("ngap: UEContextReleaseCommand to source failed",
			"amfUeNgapId", amfID, "source", peer.SourceGnbIDHex, "err", err)
	}
	s.log.Info("ngap: handover complete — UE switched to target",
		"amfUeNgapId", amfID, "target", targetHex, "targetRanUeNgapId", ranID,
		"source", peer.SourceGnbIDHex)
}

// handleHandoverCancel processes HANDOVER CANCEL from the source
// (TS 38.413 §8.4.5.2): tear down the target-side preparation and
// acknowledge the source with HANDOVER CANCEL ACKNOWLEDGE.
func (s *Server) handleHandoverCancel(ctx context.Context, conn IncomingConn, env *wire.Envelope, stream int) {
	if env.Type != wire.InitiatingMessage {
		s.log.Warn("ngap: HandoverCancel with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	if s.hoDisp == nil {
		s.log.Warn("ngap: HandoverCancel but no GMM dispatcher configured")
		return
	}
	var hc genngap.HandoverCancel
	if err := hc.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: HandoverCancel decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var amfID, ranID int64
	for i := range hc.ProtocolIEs {
		ie := &hc.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				ranID = int64(*ie.Value.RANUENGAPID)
			}
		}
	}
	if amfID == 0 || ranID == 0 {
		s.log.Warn("ngap: HandoverCancel missing UE NGAP IDs", "peer", conn.RemoteAddr())
		return
	}

	sourceHex := s.GnbGlobalIDHex(conn.RemoteAddr())
	peer, err := s.hoDisp.DispatchHandoverCancel(ctx, amfID, ranID, sourceHex)
	if err != nil {
		s.log.Warn("ngap: HandoverCancel dispatch failed", "amfUeNgapId", amfID, "err", err)
		return
	}
	// Release whatever the target prepared (cause radioNetwork/
	// handover-cancelled) — best-effort.
	if peer.TargetGnbIDHex != "" {
		if err := s.SendUEContextReleaseCommand(peer.TargetGnbIDHex, amfID, peer.TargetRANUENGAPID, true); err != nil {
			s.log.Warn("ngap: target release after cancel failed",
				"amfUeNgapId", amfID, "target", peer.TargetGnbIDHex, "err", err)
		}
	}
	// HANDOVER CANCEL ACKNOWLEDGE to the source (§8.4.5.2).
	ackPDU, err := encodeHandoverCancelAcknowledge(amfID, ranID)
	if err != nil {
		s.log.Error("ngap: encode HandoverCancelAcknowledge failed", "err", err)
		return
	}
	if err := conn.Send(ackPDU, stream); err != nil {
		s.log.Error("ngap: send HandoverCancelAcknowledge failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	s.log.Info("ngap: handover cancelled by source",
		"amfUeNgapId", amfID, "source", sourceHex, "target", peer.TargetGnbIDHex)
}

// handleUplinkRANStatusTransfer relays the source's PDCP SN status to
// the target as DOWNLINK RAN STATUS TRANSFER (TS 38.413 §8.4.6.2 /
// §8.4.7.2) — the RAN Status Transfer Transparent Container passes
// through unchanged; only the UE-ID pair is rewritten to the target's
// association.
func (s *Server) handleUplinkRANStatusTransfer(ctx context.Context, conn IncomingConn, env *wire.Envelope, stream int) {
	if env.Type != wire.InitiatingMessage {
		return
	}
	if s.hoDisp == nil {
		s.log.Warn("ngap: UplinkRANStatusTransfer but no GMM dispatcher configured")
		return
	}
	var ul genngap.UplinkRANStatusTransfer
	if err := ul.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: UplinkRANStatusTransfer decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var amfID int64
	var container *genngap.RANStatusTransferTransparentContainer
	for i := range ul.ProtocolIEs {
		ie := &ul.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdRANStatusTransferTransparentContainer):
			container = ie.Value.RANStatusTransferTransparentContainer
		}
	}
	if amfID == 0 || container == nil {
		s.log.Warn("ngap: UplinkRANStatusTransfer missing mandatory IE",
			"peer", conn.RemoteAddr())
		return
	}
	peer, err := s.hoDisp.LookupHandoverRelay(ctx, amfID)
	if err != nil || peer.Phase != gmm.HOPhaseExecuting {
		// No commanded handover — "the target NG-RAN node shall ignore
		// the message" if no prepared handover exists (§8.4.7.3); the
		// AMF drops symmetric.
		s.log.Warn("ngap: UplinkRANStatusTransfer outside EXECUTING — dropped",
			"amfUeNgapId", amfID, "err", err)
		return
	}
	pdu, err := encodeDownlinkRANStatusTransfer(amfID, peer.TargetRANUENGAPID, container)
	if err != nil {
		s.log.Error("ngap: encode DownlinkRANStatusTransfer failed", "err", err)
		return
	}
	// Target may live on a peer pod (the uplink landed on the source's
	// owner) — the chokepoint routes either way.
	if err := s.sendToGnb(ctx, peer.TargetGnbIDHex, pdu); err != nil {
		s.log.Warn("ngap: target gNB unreachable; RAN status not relayed",
			"amfUeNgapId", amfID, "target", peer.TargetGnbIDHex, "err", err)
		return
	}
	s.log.Info("ngap: RAN status relayed source → target",
		"amfUeNgapId", amfID, "target", peer.TargetGnbIDHex)
}

// handleUEContextRelease handles the successful outcome of an
// AMF-initiated UE Context Release (TS 38.413 §8.3.3.2). Two callers
// share the procedure:
//
//   - during a handover this is the source confirming its context is
//     gone, which closes the handover bookkeeping and stops
//     TWaitUECtxRelease;
//   - during an AN Release (TS 23.502 §4.2.6) it is the serving RAN
//     confirming the N2/N3 release — the UE enters CM-IDLE and the
//     mobile reachable timer starts (TS 24.501 §5.3.7).
func (s *Server) handleUEContextRelease(ctx context.Context, conn IncomingConn, env *wire.Envelope) {
	if env.Type != wire.SuccessfulOutcome {
		s.log.Warn("ngap: UEContextRelease with unexpected message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	var rc genngap.UEContextReleaseComplete
	if err := rc.UnmarshalAPER(env.Value); err != nil {
		s.log.Error("ngap: UEContextReleaseComplete decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var amfID int64
	for i := range rc.ProtocolIEs {
		ie := &rc.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdAMFUENGAPID) && ie.Value.AMFUENGAPID != nil {
			amfID = int64(*ie.Value.AMFUENGAPID)
		}
	}
	if amfID == 0 {
		return
	}
	if s.hoDisp != nil {
		err := s.hoDisp.DispatchHandoverSourceReleased(ctx, amfID)
		if err == nil {
			// Drop the UE's live-association binding only if it still
			// points at the SOURCE connection this COMPLETE arrived on.
			// Same-pod handover: HANDOVER NOTIFY already rebound the UE
			// to the target conn — no-op. Cross-pod handover: the NOTIFY
			// rebound happened on the target's pod, so this pod's
			// binding is a stale source pointer that must go (a later
			// SBI downlink here must miss locally and take the
			// forwarding/paging path, not write to the released source).
			s.forgetUEConnIf(amfID, conn)
			s.log.Info("ngap: source UE context released — handover closed", "amfUeNgapId", amfID)
			return
		}
		if !errors.Is(err, gmm.ErrNoHandover) {
			s.log.Warn("ngap: UEContextReleaseComplete dispatch failed",
				"amfUeNgapId", amfID, "err", err)
			return
		}
		// No handover in flight — fall through to the AN-release close.
	}
	if s.cmDisp == nil {
		return
	}
	// AN Release (TS 23.502 §4.2.6 step 7): mark the UE CM-IDLE (arms
	// the mobile reachable timer for free, TS 24.501 §5.3.7) and drop
	// the live association binding so SMF-initiated downlinks take the
	// paging path. A COMPLETE with no AN release in flight (e.g. a
	// cancelled handover's target release) is a silent no-op.
	if err := s.cmDisp.DispatchANReleaseComplete(ctx, amfID); err != nil {
		if !errors.Is(err, gmm.ErrNoANRelease) {
			s.log.Warn("ngap: AN release complete dispatch failed",
				"amfUeNgapId", amfID, "err", err)
		}
		return
	}
	s.forgetUEConn(amfID)
	s.log.Info("ngap: AN release complete — UE is CM-IDLE", "amfUeNgapId", amfID)
}

// --- gmm.HandoverSignaller (guard-timer follow-ups) ---

// SendHandoverPreparationFailure implements gmm.HandoverSignaller for
// the THandoverPrep expiry (TS 38.413 §8.4.1.3), cause radioNetwork/
// tngrelocprep-expiry.
func (s *Server) SendHandoverPreparationFailure(gnbGlobalIDHex string, amfUeNgapID, ranUeNgapID int64) error {
	pdu, err := encodeHandoverPreparationFailure(amfUeNgapID, ranUeNgapID,
		causeRadioNetwork(genngap.CauseRadioNetworkTngrelocprepExpiry))
	if err != nil {
		return err
	}
	// Guard-timer expiry fires on the scheduler leader, which may not
	// be the pod owning the source association — route via chokepoint.
	return s.sendToGnb(context.Background(), gnbGlobalIDHex, pdu)
}

// SendUEContextReleaseCommand implements gmm.HandoverSignaller — the
// AMF-initiated UE Context Release toward a gNB (TS 38.413 §8.3.3.2).
// cancelled selects the cause: radioNetwork/handover-cancelled vs
// radioNetwork/successful-handover.
func (s *Server) SendUEContextReleaseCommand(gnbGlobalIDHex string, amfUeNgapID, ranUeNgapID int64, cancelled bool) error {
	pdu, err := encodeUEContextReleaseCommand(amfUeNgapID, ranUeNgapID, cancelled)
	if err != nil {
		return err
	}
	// The addressed gNB may be owned by a peer pod (e.g. the source's
	// release after a HANDOVER NOTIFY that landed on the target's
	// owner) — route via chokepoint.
	return s.sendToGnb(context.Background(), gnbGlobalIDHex, pdu)
}

func (s *Server) sendHandoverPreparationFailure(conn IncomingConn, stream int, amfID, ranID int64, cause *genngap.Cause) {
	pdu, err := encodeHandoverPreparationFailure(amfID, ranID, cause)
	if err != nil {
		s.log.Error("ngap: encode HandoverPreparationFailure failed", "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		s.log.Error("ngap: send HandoverPreparationFailure failed",
			"peer", conn.RemoteAddr(), "err", err)
	}
}

// --- encoders ---

// encodeHandoverRequest builds the HANDOVER REQUEST (TS 38.413
// §9.2.3.4) toward the target gNB. Mandatory IEs emitted: AMF UE NGAP
// ID, Handover Type, Cause (relayed from HANDOVER REQUIRED), UE
// Aggregate Maximum Bit Rate (provisioned through UDM SDM),
// UE Security Capabilities (reconstructed from the selected NAS
// algorithms), Security Context (fresh {NH, NCC} per TS 33.501
// §6.9.2.3.3), PDU Session Resource Setup List (establishment-time
// §9.3.4.1 transfers), Allowed NSSAI, Source to Target Transparent
// Container (relayed), GUAMI.
func (s *Server) encodeHandoverRequest(amfID int64, cause *genngap.Cause, container []byte, res *gmm.HandoverRequiredResult) ([]byte, error) {
	if len(res.NH) != 32 {
		return nil, fmt.Errorf("ngap: NH len=%d, want 32", len(res.NH))
	}
	if len(s.identity.ServedGUAMIs) == 0 {
		return nil, errors.New("ngap: HandoverRequest requires at least one served GUAMI")
	}
	if res.UEAggregateMaximumBitRateUL == 0 || res.UEAggregateMaximumBitRateDL == 0 {
		return nil, errors.New("ngap: HandoverRequest requires provisioned UE-AMBR")
	}
	if cause == nil {
		cause = causeRadioNetwork(genngap.CauseRadioNetworkHandoverDesirableForRadioReason)
	}

	msg := &genngap.HandoverRequest{}
	add := func(id int64, crit genngap.Criticality, v genngap.HandoverRequestIEsValue) {
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.HandoverRequestIEsEntry{
			Id: genngap.ProtocolIEID(id), Criticality: crit, Value: v,
		})
	}

	amfUeID := genngap.AMFUENGAPID(amfID)
	add(genngap.IdAMFUENGAPID, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present: genngap.HandoverRequestIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
	})
	hoType := genngap.HandoverTypeIntra5gs
	add(genngap.IdHandoverType, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present: genngap.HandoverRequestIEsValuePresentHandoverType, HandoverType: &hoType,
	})
	add(genngap.IdCause, genngap.CriticalityIgnore, genngap.HandoverRequestIEsValue{
		Present: genngap.HandoverRequestIEsValuePresentCause, Cause: cause,
	})
	ambr := &genngap.UEAggregateMaximumBitRate{
		UEAggregateMaximumBitRateDL: genngap.BitRate(res.UEAggregateMaximumBitRateDL),
		UEAggregateMaximumBitRateUL: genngap.BitRate(res.UEAggregateMaximumBitRateUL),
	}
	add(genngap.IdUEAggregateMaximumBitRate, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present: genngap.HandoverRequestIEsValuePresentUEAggregateMaximumBitRate, UEAggregateMaximumBitRate: ambr,
	})
	secCaps := ueSecurityCapabilitiesFromAlgs(res.EncAlgID, res.IntAlgID)
	add(genngap.IdUESecurityCapabilities, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present: genngap.HandoverRequestIEsValuePresentUESecurityCapabilities, UESecurityCapabilities: secCaps,
	})
	secCtx := &genngap.SecurityContext{
		NextHopChainingCount: genngap.NextHopChainingCount(res.NCC),
		NextHopNH:            genngap.SecurityKey(asnruntime.BitString{Bytes: append([]byte(nil), res.NH...), BitLength: 256}),
	}
	add(genngap.IdSecurityContext, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present: genngap.HandoverRequestIEsValuePresentSecurityContext, SecurityContext: secCtx,
	})

	var setupList genngap.PDUSessionResourceSetupListHOReq
	for _, sess := range res.Sessions {
		snssai := genngap.SNSSAI{SST: genngap.SST([]byte{sess.SST})}
		if len(sess.SD) == 3 {
			sd := genngap.SD(append([]byte(nil), sess.SD...))
			snssai.SD = &sd
		}
		setupList = append(setupList, genngap.PDUSessionResourceSetupItemHOReq{
			PDUSessionID:            genngap.PDUSessionID(sess.PDUSessionID),
			SNSSAI:                  snssai,
			HandoverRequestTransfer: append([]byte(nil), sess.Transfer...),
		})
	}
	if len(setupList) == 0 {
		return nil, errors.New("ngap: HandoverRequest with no PDU sessions")
	}
	add(genngap.IdPDUSessionResourceSetupListHOReq, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present:                          genngap.HandoverRequestIEsValuePresentPDUSessionResourceSetupListHOReq,
		PDUSessionResourceSetupListHOReq: &setupList,
	})

	allowed := allowedNSSAIFor(res)
	add(genngap.IdAllowedNSSAI, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present: genngap.HandoverRequestIEsValuePresentAllowedNSSAI, AllowedNSSAI: &allowed,
	})
	s2t := genngap.SourceToTargetTransparentContainer(append([]byte(nil), container...))
	add(genngap.IdSourceToTargetTransparentContainer, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present:                            genngap.HandoverRequestIEsValuePresentSourceToTargetTransparentContainer,
		SourceToTargetTransparentContainer: &s2t,
	})
	g0 := s.identity.ServedGUAMIs[0]
	guami := &genngap.GUAMI{
		PLMNIdentity: genngap.PLMNIdentity(append([]byte(nil), g0.PLMN...)),
		AMFRegionID:  genngap.AMFRegionID(asnruntime.BitString{Bytes: []byte{g0.AMFRegionID}, BitLength: 8}),
		AMFSetID:     genngap.AMFSetID(asnruntime.BitString{Bytes: []byte{byte(g0.AMFSetID >> 2), byte((g0.AMFSetID & 0x3) << 6)}, BitLength: 10}),
		AMFPointer:   genngap.AMFPointer(asnruntime.BitString{Bytes: []byte{g0.AMFPointer << 2}, BitLength: 6}),
	}
	add(genngap.IdGUAMI, genngap.CriticalityReject, genngap.HandoverRequestIEsValue{
		Present: genngap.HandoverRequestIEsValuePresentGUAMI, GUAMI: guami,
	})

	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal HandoverRequest: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeHandoverResourceAllocation,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1 — HandoverResourceAllocation criticality=reject
		Value:         inner,
	})
}

// ueSecurityCapabilitiesFromAlgs reconstructs the UE Security
// Capabilities IE (TS 38.413 §9.3.1.86) from the NAS-selected
// algorithm IDs. Honest simplification: the full 16-bit capability
// bitmaps the UE reported at registration are not persisted; only the
// selected NEA/NIA bit is set (NEA0/NIA0 support is mandated in all
// UEs, TS 33.501 §5.2.2, and needs no bit).
func ueSecurityCapabilitiesFromAlgs(encAlgID, intAlgID uint8) *genngap.UESecurityCapabilities {
	bitmap := func(algID uint8) asnruntime.BitString {
		b := make([]byte, 2)
		if algID >= 1 && algID <= 3 {
			b[0] |= 0x80 >> (algID - 1)
		}
		return asnruntime.BitString{Bytes: b, BitLength: 16}
	}
	return &genngap.UESecurityCapabilities{
		NRencryptionAlgorithms:             genngap.NRencryptionAlgorithms(bitmap(encAlgID)),
		NRintegrityProtectionAlgorithms:    genngap.NRintegrityProtectionAlgorithms(bitmap(intAlgID)),
		EUTRAencryptionAlgorithms:          genngap.EUTRAencryptionAlgorithms(bitmap(0)),
		EUTRAintegrityProtectionAlgorithms: genngap.EUTRAintegrityProtectionAlgorithms(bitmap(0)),
	}
}

// allowedNSSAIFor builds the Allowed NSSAI IE (TS 38.413 §9.3.1.31)
// from the persisted NSSF answer, falling back to the S-NSSAIs of the
// handed-over sessions, then to SST=1 (matching the AMF's default
// PLMNSupport slice).
func allowedNSSAIFor(res *gmm.HandoverRequiredResult) genngap.AllowedNSSAI {
	if res.AllowedNssaiJSON != "" {
		var auth gmm.NssfAuthorizedSliceInfo
		if err := json.Unmarshal([]byte(res.AllowedNssaiJSON), &auth); err == nil {
			var out genngap.AllowedNSSAI
			for _, an := range auth.AllowedNssaiList {
				for _, sn := range an.AllowedSnssaiList {
					item := genngap.AllowedNSSAIItem{
						SNSSAI: genngap.SNSSAI{SST: genngap.SST([]byte{byte(sn.AllowedSnssai.SST)})},
					}
					if sd := decodeSDHex(sn.AllowedSnssai.SD); sd != nil {
						v := genngap.SD(sd)
						item.SNSSAI.SD = &v
					}
					out = append(out, item)
					if len(out) == 8 { // AllowedNSSAI SIZE(1..8)
						return out
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	seen := map[uint8]bool{}
	var out genngap.AllowedNSSAI
	for _, sess := range res.Sessions {
		if seen[sess.SST] || sess.SST == 0 || len(out) == 8 {
			continue
		}
		seen[sess.SST] = true
		item := genngap.AllowedNSSAIItem{
			SNSSAI: genngap.SNSSAI{SST: genngap.SST([]byte{sess.SST})},
		}
		if len(sess.SD) == 3 {
			v := genngap.SD(append([]byte(nil), sess.SD...))
			item.SNSSAI.SD = &v
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		out = genngap.AllowedNSSAI{{SNSSAI: genngap.SNSSAI{SST: genngap.SST([]byte{1})}}}
	}
	return out
}

func decodeSDHex(s string) []byte {
	if len(s) != 6 {
		return nil
	}
	out := make([]byte, 3)
	for i := 0; i < 3; i++ {
		hi, ok1 := hexNibble(s[i*2])
		lo, ok2 := hexNibble(s[i*2+1])
		if !ok1 || !ok2 {
			return nil
		}
		out[i] = hi<<4 | lo
	}
	return out
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// encodeHandoverCommand builds the HANDOVER COMMAND (TS 38.413
// §9.2.3.2) toward the source: UE-ID pair, Handover Type, the
// admitted sessions' PDU Session Resource Handover List (each item's
// §9.3.4.10 Handover Command Transfer is the empty all-optional
// SEQUENCE — no data forwarding tunnels are brokered; see the honesty
// note in docs), and the relayed Target to Source Transparent
// Container.
func encodeHandoverCommand(amfID, sourceRanID int64, admitted []gmm.HOAdmittedSession, t2sContainer []byte) ([]byte, error) {
	msg := &genngap.HandoverCommand{}
	add := func(id int64, crit genngap.Criticality, v genngap.HandoverCommandIEsValue) {
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.HandoverCommandIEsEntry{
			Id: genngap.ProtocolIEID(id), Criticality: crit, Value: v,
		})
	}
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(sourceRanID)
	add(genngap.IdAMFUENGAPID, genngap.CriticalityReject, genngap.HandoverCommandIEsValue{
		Present: genngap.HandoverCommandIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
	})
	add(genngap.IdRANUENGAPID, genngap.CriticalityReject, genngap.HandoverCommandIEsValue{
		Present: genngap.HandoverCommandIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
	})
	hoType := genngap.HandoverTypeIntra5gs
	add(genngap.IdHandoverType, genngap.CriticalityReject, genngap.HandoverCommandIEsValue{
		Present: genngap.HandoverCommandIEsValuePresentHandoverType, HandoverType: &hoType,
	})
	if len(admitted) > 0 {
		emptyTransfer, err := (&genngap.HandoverCommandTransfer{}).MarshalAPER()
		if err != nil {
			return nil, fmt.Errorf("ngap: marshal HandoverCommandTransfer: %w", err)
		}
		var list genngap.PDUSessionResourceHandoverList
		for _, adm := range admitted {
			list = append(list, genngap.PDUSessionResourceHandoverItem{
				PDUSessionID:            genngap.PDUSessionID(adm.PDUSessionID),
				HandoverCommandTransfer: append([]byte(nil), emptyTransfer...),
			})
		}
		add(genngap.IdPDUSessionResourceHandoverList, genngap.CriticalityIgnore, genngap.HandoverCommandIEsValue{
			Present:                        genngap.HandoverCommandIEsValuePresentPDUSessionResourceHandoverList,
			PDUSessionResourceHandoverList: &list,
		})
	}
	t2s := genngap.TargetToSourceTransparentContainer(append([]byte(nil), t2sContainer...))
	add(genngap.IdTargetToSourceTransparentContainer, genngap.CriticalityReject, genngap.HandoverCommandIEsValue{
		Present:                            genngap.HandoverCommandIEsValuePresentTargetToSourceTransparentContainer,
		TargetToSourceTransparentContainer: &t2s,
	})
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal HandoverCommand: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: procCodeHandoverPreparation,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1 — HandoverPreparation criticality=reject
		Value:         inner,
	})
}

// encodeHandoverPreparationFailure builds TS 38.413 §9.2.3.3 —
// AMF UE NGAP ID + RAN UE NGAP ID + Cause, all mandatory.
func encodeHandoverPreparationFailure(amfID, ranID int64, cause *genngap.Cause) ([]byte, error) {
	if cause == nil {
		cause = causeProtocol(genngap.CauseProtocolUnspecified)
	}
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(ranID)
	msg := &genngap.HandoverPreparationFailure{
		ProtocolIEs: []genngap.HandoverPreparationFailureIEsEntry{
			{
				Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.HandoverPreparationFailureIEsValue{
					Present: genngap.HandoverPreparationFailureIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.HandoverPreparationFailureIEsValue{
					Present: genngap.HandoverPreparationFailureIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdCause), Criticality: genngap.CriticalityIgnore,
				Value: genngap.HandoverPreparationFailureIEsValue{
					Present: genngap.HandoverPreparationFailureIEsValuePresentCause, Cause: cause,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal HandoverPreparationFailure: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.UnsuccessfulOutcome,
		ProcedureCode: procCodeHandoverPreparation,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
}

// encodeHandoverCancelAcknowledge builds TS 38.413 §9.2.3.12.
func encodeHandoverCancelAcknowledge(amfID, ranID int64) ([]byte, error) {
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(ranID)
	msg := &genngap.HandoverCancelAcknowledge{
		ProtocolIEs: []genngap.HandoverCancelAcknowledgeIEsEntry{
			{
				Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.HandoverCancelAcknowledgeIEsValue{
					Present: genngap.HandoverCancelAcknowledgeIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityIgnore,
				Value: genngap.HandoverCancelAcknowledgeIEsValue{
					Present: genngap.HandoverCancelAcknowledgeIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal HandoverCancelAcknowledge: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: procCodeHandoverCancel,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1 — HandoverCancellation criticality=reject
		Value:         inner,
	})
}

// encodeUEContextReleaseCommand builds TS 38.413 §9.2.2.5 with the
// UE-NGAP-IDs pair (or the AMF-only alternative when the RAN side is
// unknown) and a handover cause.
func encodeUEContextReleaseCommand(amfID, ranID int64, cancelled bool) ([]byte, error) {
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
	causeVal := genngap.CauseRadioNetworkSuccessfulHandover
	if cancelled {
		causeVal = genngap.CauseRadioNetworkHandoverCancelled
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
					Cause:   causeRadioNetwork(causeVal),
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal UEContextReleaseCommand: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeUEContextRelease,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1 — UEContextRelease criticality=reject
		Value:         inner,
	})
}

// encodeDownlinkRANStatusTransfer builds TS 38.413 §9.2.3.14, carrying
// the source's RAN Status Transfer Transparent Container unchanged.
func encodeDownlinkRANStatusTransfer(amfID, targetRanID int64, container *genngap.RANStatusTransferTransparentContainer) ([]byte, error) {
	amfUeID := genngap.AMFUENGAPID(amfID)
	ranUeID := genngap.RANUENGAPID(targetRanID)
	msg := &genngap.DownlinkRANStatusTransfer{
		ProtocolIEs: []genngap.DownlinkRANStatusTransferIEsEntry{
			{
				Id: genngap.ProtocolIEID(genngap.IdAMFUENGAPID), Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkRANStatusTransferIEsValue{
					Present: genngap.DownlinkRANStatusTransferIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdRANUENGAPID), Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkRANStatusTransferIEsValue{
					Present: genngap.DownlinkRANStatusTransferIEsValuePresentRANUENGAPID, RANUENGAPID: &ranUeID,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdRANStatusTransferTransparentContainer), Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkRANStatusTransferIEsValue{
					Present:                               genngap.DownlinkRANStatusTransferIEsValuePresentRANStatusTransferTransparentContainer,
					RANStatusTransferTransparentContainer: container,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal DownlinkRANStatusTransfer: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeDownlinkRANStatusTransfer,
		Criticality:   wire.CriticalityIgnore, // §9.4 Table 9.4-1 — DownlinkRANStatusTransfer criticality=ignore
		Value:         inner,
	})
}

// convertAckTransferToSetupResponse re-encodes the target's Handover
// Request Acknowledge Transfer (TS 38.413 §9.3.4.11 — DL NGU UP TNL
// Information + QoS Flow Setup Response List) as a PDU Session
// Resource Setup Response Transfer (§9.3.4.2), the N2 SM shape this
// repo's SMF accepts on Nsmf_PDUSession UpdateSMContext. The DL
// endpoint the SMF installs on the UPF is the target gNB's — i.e. the
// actual N3 path switch.
func convertAckTransferToSetupResponse(ackBlob []byte) ([]byte, error) {
	var ack genngap.HandoverRequestAcknowledgeTransfer
	if err := ack.UnmarshalAPER(ackBlob); err != nil {
		return nil, fmt.Errorf("ngap: decode HandoverRequestAcknowledgeTransfer: %w", err)
	}
	var flows genngap.AssociatedQosFlowList
	for _, f := range ack.QosFlowSetupResponseList {
		flows = append(flows, genngap.AssociatedQosFlowItem{QosFlowIdentifier: f.QosFlowIdentifier})
	}
	if len(flows) == 0 {
		return nil, errors.New("ngap: ack transfer has no QoS flows")
	}
	resp := &genngap.PDUSessionResourceSetupResponseTransfer{
		DLQosFlowPerTNLInformation: genngap.QosFlowPerTNLInformation{
			UPTransportLayerInformation: ack.DLNGUUPTNLInformation,
			AssociatedQosFlowList:       flows,
		},
	}
	return resp.MarshalAPER()
}

// targetGnbIDHexFromTargetID extracts the target gNB's GlobalGnbIDHex
// from the Target ID IE (TS 38.413 §9.3.1.25) — only the
// targetRANNodeID → GlobalGNBID alternative is supported (intra-5GS;
// ng-eNB / N3IWF targets are out of scope).
func targetGnbIDHexFromTargetID(t *genngap.TargetID) string {
	if t == nil || t.Present != genngap.TargetIDPresentTargetRANNodeID || t.TargetRANNodeID == nil {
		return ""
	}
	id := t.TargetRANNodeID.GlobalRANNodeID
	if id.Present != genngap.GlobalRANNodeIDPresentGlobalGNBID || id.GlobalGNBID == nil {
		return ""
	}
	g := id.GlobalGNBID
	if g.GNBID.Present != genngap.GNBIDPresentGNBID || g.GNBID.GNBID == nil {
		return ""
	}
	return FormatGlobalGnbIDHex(g.GNBID.GNBID.Bytes)
}

// --- small cause helpers (causeMisc / causeProtocol live in ngsetup.go) ---

func causeRadioNetwork(v genngap.CauseRadioNetwork) *genngap.Cause {
	return &genngap.Cause{Present: genngap.CausePresentRadioNetwork, RadioNetwork: &v}
}

func causeTransport(v genngap.CauseTransport) *genngap.Cause {
	return &genngap.Cause{Present: genngap.CausePresentTransport, Transport: &v}
}

// Compile-time check: the concrete gmm dispatcher satisfies the
// handover surface this file consumes, and the server satisfies the
// gmm-side signaller.
var (
	_ handoverDispatcher    = (*gmm.Dispatcher)(nil)
	_ gmm.HandoverSignaller = (*Server)(nil)
)
