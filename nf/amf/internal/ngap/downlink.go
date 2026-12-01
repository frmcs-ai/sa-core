// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"context"
	"errors"
	"fmt"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodePDUSessionResourceSetup identifies the PDU Session Resource
// Setup elementary procedure (TS 38.413 §9.2.1.1).
const procCodePDUSessionResourceSetup = 29

// ErrNoUEConn is returned when no live gNB association is registered
// for the target AMF-UE-NGAP-ID — e.g. the UE went idle or the pod
// holding the association died.
var ErrNoUEConn = errors.New("ngap: no live gNB association for UE")

// ueConn is one UE's live gNB association: the connection plus the
// stream its NAS signalling flows on.
type ueConn struct {
	conn   IncomingConn
	stream int
}

// rememberUEConn records the UE's live association so out-of-band
// downlinks (SMF-initiated N1/N2 via Namf_Communication) can reach
// the right gNB. Called from the InitialUEMessage and UplinkNAS
// handlers — the association is refreshed on every uplink because
// the UE may have re-attached to a different gNB (or a different AMF
// pod took over; the surviving pod re-learns on the next uplink).
//
// This registry is per-process and non-authoritative: it holds
// *connections*, which are inherently pod-local (an SCTP association
// terminates on one pod). The authoritative UE context still lives
// in UDSF. When a pod dies its registry dies with it; the gNB
// re-establishes and the new pod repopulates on the next uplink.
func (s *Server) rememberUEConn(amfUeNgapID int64, conn IncomingConn, stream int) {
	s.ueConnMu.Lock()
	s.ueConn[amfUeNgapID] = ueConn{conn: conn, stream: stream}
	s.ueConnMu.Unlock()
}

// forgetUEConn drops a UE's association (on UE Context Release or
// association teardown).
func (s *Server) forgetUEConn(amfUeNgapID int64) {
	s.ueConnMu.Lock()
	delete(s.ueConn, amfUeNgapID)
	s.ueConnMu.Unlock()
}

// forgetUEConnIf drops the UE's binding only when it still points at
// conn. Used by the handover source-release close: on the pod that
// owned the SOURCE association the binding is a stale source pointer
// (the target rebind happened on the target's pod); on a same-pod
// handover the binding already points at the target conn and must
// survive.
func (s *Server) forgetUEConnIf(amfUeNgapID int64, conn IncomingConn) {
	s.ueConnMu.Lock()
	if uc, ok := s.ueConn[amfUeNgapID]; ok && uc.conn == conn {
		delete(s.ueConn, amfUeNgapID)
	}
	s.ueConnMu.Unlock()
}

// forgetConnUEs drops every UE bound to a dying connection. Called
// when an association's Recv loop exits (via releaseConnUEs). Returns
// the affected AMF-UE-NGAP-IDs so the caller can report the NAS
// signalling connection release to the 5GMM layer.
func (s *Server) forgetConnUEs(conn IncomingConn) []int64 {
	s.ueConnMu.Lock()
	var ids []int64
	for id, uc := range s.ueConn {
		if uc.conn == conn {
			delete(s.ueConn, id)
			ids = append(ids, id)
		}
	}
	s.ueConnMu.Unlock()
	return ids
}

func (s *Server) lookupUEConn(amfUeNgapID int64) (ueConn, bool) {
	s.ueConnMu.RLock()
	uc, ok := s.ueConn[amfUeNgapID]
	s.ueConnMu.RUnlock()
	return uc, ok
}

// N1N2 is one SMF-initiated downlink toward a UE (the payload of a
// Namf_Communication N1N2MessageTransfer, TS 29.518 §5.2.2.3.1).
type N1N2 struct {
	AMFUENGAPID  int64
	RANUENGAPID  int64
	PDUSessionID int
	// GNBGlobalIDHex is the UE's serving gNB from the authoritative
	// UDSF record (SUPI index). Routing hint only — when the UE has no
	// live association on THIS pod, the PDU is forwarded to the pod
	// owning that gNB's association (forward.go, implementation
	// architecture). Empty = legacy pod-local behavior.
	GNBGlobalIDHex string
	// N1 is a NAS-security-protected 5GMM wire PDU produced by GMM.
	N1 []byte
	// N2SetupTransfer is the PDU Session Resource Setup Request
	// Transfer (TS 38.413 §9.3.4.1) APER blob. Optional; when
	// present the AMF sends a PDU Session Resource Setup Request and
	// carries N1 inside it. When absent, N1 goes via DownlinkNASTransport.
	N2SetupTransfer []byte
	// N2ModifyTransfer is the PDU Session Resource Modify Request
	// Transfer (TS 38.413 §9.3.4.3) APER blob. Optional; when present
	// the AMF sends a PDU Session Resource Modify Request (§9.2.1.5)
	// with N1 as the modify item's NAS-PDU. Mutually exclusive with
	// N2SetupTransfer (one n2InfoContainer per N1N2MessageTransfer).
	N2ModifyTransfer []byte
	// SNSSAI for the PDU session resource item (mandatory when N2 set).
	SST byte
	SD  []byte
	// UE-AMBR comes from the AMF's persisted Nudm_SDM subscription
	// snapshot. It is carried on setup so the NG-RAN can enforce the
	// aggregate non-GBR rate and derive the mandatory E1 UE DL AMBR.
	UEAggregateMaximumBitRateUL uint64
	UEAggregateMaximumBitRateDL uint64
}

// DeliverN1N2 pushes an SMF-initiated N1/N2 to the UE's gNB. If an N2
// setup transfer is present it emits a PDU Session Resource Setup
// Request (with N1 embedded as the item's NAS-PDU, TS 38.413
// §9.2.1.1); an N2 modify transfer emits a PDU Session Resource
// Modify Request (§9.2.1.5, N1 as the item's NAS-PDU); otherwise it
// emits a DownlinkNASTransport carrying N1.
//
// Routing: a live association on this pod is the byte-identical fast
// path. Otherwise, when cross-pod forwarding is configured and the
// UE's serving gNB (m.GNBGlobalIDHex) is owned by a fresh peer pod,
// the PDU is forwarded there (forward.go). Returns ErrNoUEConn when
// the UE has no live association anywhere reachable — the caller's
// paging fallback applies exactly as before.
func (s *Server) DeliverN1N2(m N1N2) error {
	var pdu []byte
	var err error
	if len(m.N2SetupTransfer) > 0 {
		pdu, err = encodePDUSessionResourceSetupRequest(m)
	} else if len(m.N2ModifyTransfer) > 0 {
		pdu, err = encodePDUSessionResourceModifyRequest(m)
	} else if len(m.N1) > 0 {
		pdu, err = encodeDownlinkNASTransport(m.AMFUENGAPID, m.RANUENGAPID, m.N1)
	} else {
		return errors.New("ngap: DeliverN1N2 with neither N1 nor N2")
	}
	if err != nil {
		return err
	}
	return s.sendUEAssociated(m.GNBGlobalIDHex, m.AMFUENGAPID, pdu)
}

// sendUEAssociated moves one UE-associated downlink PDU to the UE's
// live NAS signalling connection: this pod's ueConn binding when
// present (byte-identical legacy fast path — same conn, same stream),
// else — implementation architecture, not 3GPP — a forward to the pod
// owning the UE's serving-gNB association, which delivers on ITS
// ueConn binding. A remote gNB whose owner has no binding either
// (CM-IDLE) and every unreachable case collapse to ErrNoUEConn so
// callers keep their legacy failure behavior. A gNB associated
// LOCALLY with no ueConn binding is the legacy CM-IDLE case:
// ErrNoUEConn, never a blind write to the association.
func (s *Server) sendUEAssociated(gnbGlobalIDHex string, amfUeNgapID int64, pdu []byte) error {
	if uc, ok := s.lookupUEConn(amfUeNgapID); ok {
		return uc.conn.Send(pdu, uc.stream)
	}
	if gnbGlobalIDHex == "" {
		return ErrNoUEConn
	}
	if _, local := s.lookupGnbConnByID(gnbGlobalIDHex); local {
		return ErrNoUEConn
	}
	err := s.forwardToOwner(context.Background(), gnbGlobalIDHex, amfUeNgapID, pdu)
	if errors.Is(err, ErrGnbUnreachable) || errors.Is(err, errPeerNoUEConn) {
		return ErrNoUEConn
	}
	return err
}

// SendDownlinkNAS pushes an out-of-band downlink NAS PDU to the UE's
// live gNB association via DownlinkNASTransport (TS 38.413 §8.6.2).
// Implements gmm.DownlinkSender — the 5GMM layer uses it for
// network-initiated procedure downlinks (Identity Request retransmit,
// Configuration Update Command, MT Deregistration Request) that are
// not replies to an inbound NGAP message. gnbGlobalIDHex is the UE's
// serving gNB from the UDSF UECtx — the cross-pod routing hint (see
// sendUEAssociated). Returns ErrNoUEConn when the UE has no live
// association anywhere reachable.
func (s *Server) SendDownlinkNAS(gnbGlobalIDHex string, amfUeNgapID, ranUeNgapID int64, nasPDU []byte) error {
	pdu, err := encodeDownlinkNASTransport(amfUeNgapID, ranUeNgapID, nasPDU)
	if err != nil {
		return err
	}
	return s.sendUEAssociated(gnbGlobalIDHex, amfUeNgapID, pdu)
}

// encodePDUSessionResourceSetupRequest builds the NGAP PDU Session
// Resource Setup Request (TS 38.413 §9.2.1.1) carrying one PDU
// session's setup transfer and, when present, the N1 NAS message the
// gNB relays to the UE.
func encodePDUSessionResourceSetupRequest(m N1N2) ([]byte, error) {
	if m.UEAggregateMaximumBitRateUL == 0 || m.UEAggregateMaximumBitRateDL == 0 {
		return nil, errors.New("ngap: PDU Session Resource Setup requires provisioned UE-AMBR")
	}
	amfID := genngap.AMFUENGAPID(m.AMFUENGAPID)
	ranID := genngap.RANUENGAPID(m.RANUENGAPID)

	snssai := genngap.SNSSAI{SST: genngap.SST([]byte{m.SST})}
	if len(m.SD) == 3 {
		sd := genngap.SD(append([]byte(nil), m.SD...))
		snssai.SD = &sd
	}
	item := genngap.PDUSessionResourceSetupItemSUReq{
		PDUSessionID:                           genngap.PDUSessionID(m.PDUSessionID),
		SNSSAI:                                 snssai,
		PDUSessionResourceSetupRequestTransfer: append([]byte(nil), m.N2SetupTransfer...),
	}
	if len(m.N1) > 0 {
		// GMM already wrapped the 5GSM payload in DL NAS TRANSPORT and
		// applied the UE's negotiated NAS security. NGAP is transparent.
		nas := genngap.NASPDU(append([]byte(nil), m.N1...))
		item.PDUSessionNASPDU = &nas
	}
	list := genngap.PDUSessionResourceSetupListSUReq{item}
	ueAMBR := genngap.UEAggregateMaximumBitRate{
		UEAggregateMaximumBitRateUL: genngap.BitRate(m.UEAggregateMaximumBitRateUL),
		UEAggregateMaximumBitRateDL: genngap.BitRate(m.UEAggregateMaximumBitRateDL),
	}

	msg := &genngap.PDUSessionResourceSetupRequest{
		ProtocolIEs: []genngap.PDUSessionResourceSetupRequestIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.PDUSessionResourceSetupRequestIEsValue{
					Present:     genngap.PDUSessionResourceSetupRequestIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &amfID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.PDUSessionResourceSetupRequestIEsValue{
					Present:     genngap.PDUSessionResourceSetupRequestIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ranID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdUEAggregateMaximumBitRate),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.PDUSessionResourceSetupRequestIEsValue{
					Present:                   genngap.PDUSessionResourceSetupRequestIEsValuePresentUEAggregateMaximumBitRate,
					UEAggregateMaximumBitRate: &ueAMBR,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdPDUSessionResourceSetupListSUReq),
				Criticality: genngap.CriticalityReject,
				Value: genngap.PDUSessionResourceSetupRequestIEsValue{
					Present:                          genngap.PDUSessionResourceSetupRequestIEsValuePresentPDUSessionResourceSetupListSUReq,
					PDUSessionResourceSetupListSUReq: &list,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal PDUSessionResourceSetupRequest: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodePDUSessionResourceSetup,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
}
