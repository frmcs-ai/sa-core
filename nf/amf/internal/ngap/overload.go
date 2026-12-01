// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// overload.go — OVERLOAD START / OVERLOAD STOP (TS 38.413 §8.7.7,
// §9.2.6.10, §9.2.6.11).
//
// Used here for one purpose: telling the RAN to stop sending this AMF
// new work. That is the first step of a graceful drain, and it is the
// piece that makes scaling DOWN safe rather than merely survivable.
//
// Without it, removing an AMF replica means killing its SCTP
// associations and letting every attached gNB discover the loss by
// abort — UEs mid-registration fail and retry, which is exactly the
// signalling burst you did not want at the moment you were trying to
// shed capacity.
//
// EMERGENCY TRAFFIC IS NEVER BLOCKED. The Overload Action chosen is
// "permit emergency sessions and mobile-terminated services only"
// (§9.3.1.37), the strongest reduction that still lets emergency
// sessions through. On a network carrying railway emergency calls,
// draining an AMF must never mean refusing them.
package ngap

import (
	"fmt"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// Procedure codes — TS 38.413 §9.4 Table 9.4-1. Both are
// non-UE-associated and CRITICALITY ignore per
// NGAP-PDU-Descriptions.asn, so a gNB that does not implement them
// drops the message instead of failing the association — which is the
// right failure mode for a drain hint.
const (
	procCodeOverloadStart = 22
	procCodeOverloadStop  = 23
)

// maxTrafficLoadReduction is the ASN.1 upper bound on Traffic Load
// Reduction Indication (INTEGER 1..99, §9.3.1.38) — the percentage of
// signalling traffic the RAN should stop sending. 99 is "as much as
// the IE can ask for"; the IE cannot express 100.
const maxTrafficLoadReduction = 99

// StartOverload asks every connected gNB to stop sending new
// non-emergency work to this AMF. Returns how many gNBs it reached.
//
// Best-effort by design: this is a hint that reduces the size of the
// disruption, not a handshake the drain depends on. A gNB that ignores
// it simply keeps sending, and the drain's wait-and-timeout still
// bounds the damage.
func (s *Server) StartOverload() (int, error) {
	pdu, err := encodeOverloadStart(
		genngap.OverloadActionPermitEmergencySessionsAndMobileTerminatedServicesOnly,
		maxTrafficLoadReduction)
	if err != nil {
		return 0, err
	}
	sent := s.broadcast(pdu)
	s.log.Info("ngap: OVERLOAD START sent — RAN asked to stop new non-emergency work",
		"gnbs", sent, "action", "permit-emergency-and-mt-only")
	return sent, nil
}

// StopOverload withdraws the overload state. Used when a drain is
// aborted — a pod that received SIGTERM, began draining, and then was
// told to keep running must put the RAN back, or it stays shunned
// until it restarts.
func (s *Server) StopOverload() (int, error) {
	pdu, err := encodeOverloadStop()
	if err != nil {
		return 0, err
	}
	sent := s.broadcast(pdu)
	s.log.Info("ngap: OVERLOAD STOP sent — AMF accepting normal work again", "gnbs", sent)
	return sent, nil
}

// encodeOverloadStart builds OVERLOAD START (§9.2.6.10).
//
// Criticalities are taken from NGAP-PDU-Contents.asn, not assumed:
// id-AMFOverloadResponse is reject, id-AMFTrafficLoadReductionIndication
// is ignore.
func encodeOverloadStart(action genngap.OverloadAction, reduction int64) ([]byte, error) {
	if reduction < 1 || reduction > maxTrafficLoadReduction {
		return nil, fmt.Errorf("ngap: traffic load reduction %d outside 1..%d",
			reduction, maxTrafficLoadReduction)
	}
	act := action
	resp := genngap.OverloadResponse{
		Present:        genngap.OverloadResponsePresentOverloadAction,
		OverloadAction: &act,
	}
	red := genngap.TrafficLoadReductionIndication(reduction)

	msg := &genngap.OverloadStart{
		ProtocolIEs: []genngap.OverloadStartIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFOverloadResponse),
				Criticality: genngap.CriticalityReject,
				Value: genngap.OverloadStartIEsValue{
					Present:          genngap.OverloadStartIEsValuePresentOverloadResponse,
					OverloadResponse: &resp,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFTrafficLoadReductionIndication),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.OverloadStartIEsValue{
					Present:                        genngap.OverloadStartIEsValuePresentTrafficLoadReductionIndication,
					TrafficLoadReductionIndication: &red,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal OverloadStart: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeOverloadStart,
		Criticality:   wire.CriticalityIgnore, // §9.4 Table 9.4-1
		Value:         inner,
	})
}

// encodeOverloadStop builds OVERLOAD STOP (§9.2.6.11). The message has
// no mandatory IEs — its presence is the signal.
func encodeOverloadStop() ([]byte, error) {
	msg := &genngap.OverloadStop{}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal OverloadStop: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeOverloadStop,
		Criticality:   wire.CriticalityIgnore,
		Value:         inner,
	})
}
