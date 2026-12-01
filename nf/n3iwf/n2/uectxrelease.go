// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n2

// uectxrelease.go — NGAP UE Context Release procedures, N3IWF side.
//
// Outbound: UE Context Release Request (TS 38.413 §8.3.2) — "the
// NG-RAN node controlling a UE-associated logical NG-connection
// initiates the procedure by sending a UE CONTEXT RELEASE REQUEST
// message towards the affected AMF". The N3IWF acts as the NG-RAN
// node (TS 23.501 §6.3.1), so every IKE-SA-death path (DPD failure,
// retransmit exhaustion, half-open expiry, peer-initiated delete)
// funnels here to tell the AMF the NWu connection is gone.
//
// Inbound: UE Context Release Command (§8.3.3) — "upon reception of
// the UE CONTEXT RELEASE COMMAND message, the NG-RAN node shall
// release all related signalling and user data transport resources
// and reply with the UE CONTEXT RELEASE COMPLETE message".

import (
	"errors"
	"fmt"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// NGAP procedure codes for the two release elementary procedures
// (TS 38.413 §9.4: id-UEContextRelease = 41, id-UEContextReleaseRequest = 42).
const (
	ProcCodeUEContextRelease        = 41 // AMF-initiated, TS 38.413 §8.3.3
	ProcCodeUEContextReleaseRequest = 42 // NG-RAN-initiated, TS 38.413 §8.3.2
)

// Radio-network cause values for the Release Request's mandatory
// Cause IE (TS 38.413 §9.3.1.2). Semantics from the §9.3.1.2 cause
// tables:
//
//	Radio connection with UE lost — "The action is requested due to
//	losing the radio connection to the UE." The dead-peer paths
//	(DPD/liveness failure per RFC 7296 §2.4, requester-retransmit
//	exhaustion per §2.1, half-open expiry) map here: on NWu the
//	IKE SA *is* the radio connection.
//
//	Release due to NG-RAN generated reason — "Release is initiated
//	due to NG-RAN generated reason." Used when the release is a
//	deliberate NWu event at the N3IWF rather than a lost peer —
//	i.e. the UE tore its IKE SA down with an INFORMATIONAL Delete
//	(TS 24.502 §7.4).
const (
	CauseRadioConnectionWithUELost        = int64(genngap.CauseRadioNetworkRadioConnectionWithUeLost)
	CauseReleaseDueToNgranGeneratedReason = int64(genngap.CauseRadioNetworkReleaseDueToNgranGeneratedReason)
)

// EncodeUEContextReleaseRequest builds and APER-encodes the §9.2.2.4
// UE CONTEXT RELEASE REQUEST. Mandatory IEs:
//
//	AMFUENGAPID  M  reject
//	RANUENGAPID  M  reject
//	Cause        M  ignore   — radio-network CHOICE arm (§9.3.1.2)
//
// psis optionally fills the PDU Session Resource List IE (0..1,
// reject) with the PDU sessions to release; nil/empty omits it (the
// N3IWF's per-PDU-session state today is the ChildSA slice, which
// carries no PSI — callers pass nil until PDU Session Resource Setup
// hands the N3IWF session identities to echo back).
//
// The elementary procedure's assigned criticality is ignore
// (TS 38.413 §9.4 uEContextReleaseRequest).
func EncodeUEContextReleaseRequest(amfUEID uint64, ranUEID uint32, cause int64, psis []int64) ([]byte, error) {
	if cause < 0 || cause > 44 {
		// CauseRadioNetwork ::= ENUMERATED — 45 root values (§9.3.1.2).
		return nil, fmt.Errorf("n2: radio-network cause %d out of range (TS 38.413 §9.3.1.2)", cause)
	}
	amfID := genngap.AMFUENGAPID(amfUEID)
	ranID := genngap.RANUENGAPID(ranUEID)
	rnCause := genngap.CauseRadioNetwork(cause)

	msg := &genngap.UEContextReleaseRequest{}
	msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.UEContextReleaseRequestIEsEntry{
		Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
		Criticality: genngap.CriticalityReject,
		Value: genngap.UEContextReleaseRequestIEsValue{
			Present:     genngap.UEContextReleaseRequestIEsValuePresentAMFUENGAPID,
			AMFUENGAPID: &amfID,
		},
	})
	msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.UEContextReleaseRequestIEsEntry{
		Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
		Criticality: genngap.CriticalityReject,
		Value: genngap.UEContextReleaseRequestIEsValue{
			Present:     genngap.UEContextReleaseRequestIEsValuePresentRANUENGAPID,
			RANUENGAPID: &ranID,
		},
	})
	if len(psis) > 0 {
		var list genngap.PDUSessionResourceListCxtRelReq
		for _, psi := range psis {
			if psi < 0 || psi > 255 {
				return nil, fmt.Errorf("n2: PDU session ID %d out of range (TS 38.413 §9.3.1.50)", psi)
			}
			list = append(list, genngap.PDUSessionResourceItemCxtRelReq{
				PDUSessionID: genngap.PDUSessionID(psi),
			})
		}
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.UEContextReleaseRequestIEsEntry{
			Id:          genngap.ProtocolIEID(genngap.IdPDUSessionResourceListCxtRelReq),
			Criticality: genngap.CriticalityReject,
			Value: genngap.UEContextReleaseRequestIEsValue{
				Present:                         genngap.UEContextReleaseRequestIEsValuePresentPDUSessionResourceListCxtRelReq,
				PDUSessionResourceListCxtRelReq: &list,
			},
		})
	}
	msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.UEContextReleaseRequestIEsEntry{
		Id:          genngap.ProtocolIEID(genngap.IdCause),
		Criticality: genngap.CriticalityIgnore,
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
		return nil, fmt.Errorf("n2: UEContextReleaseRequest encode: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: ProcCodeUEContextReleaseRequest,
		Criticality:   wire.CriticalityIgnore,
		Value:         inner,
	})
}

// ReleaseCommand is the parsed form of a UE CONTEXT RELEASE COMMAND
// (§9.2.2.5) received from the AMF. The UE NGAP IDs IE is a CHOICE:
// the pair when the AMF knows both IDs, AMF-UE-NGAP-ID alone
// otherwise ("shall contain both ... if available, otherwise the
// message shall contain the AMF UE NGAP ID IE").
type ReleaseCommand struct {
	AMFUENGAPID uint64
	RANUENGAPID uint32
	HasRANUEID  bool // false when the AMF sent the AMF-UE-NGAP-ID-only arm

	// CauseRadioNetwork is the §9.3.1.2 radio-network cause value,
	// or -1 when the AMF used a different CHOICE arm (NAS cause for
	// deregistration etc.) — the N3IWF releases either way, the
	// value is informational.
	CauseRadioNetwork int64
}

// DecodeUEContextReleaseCommand unwraps an NGAP-PDU envelope carrying
// a UEContextReleaseCommand (TS 38.413 §9.2.2.5).
func DecodeUEContextReleaseCommand(pdu []byte) (*ReleaseCommand, error) {
	env, err := wire.Decode(pdu)
	if err != nil {
		return nil, fmt.Errorf("n2: NGAP-PDU decode: %w", err)
	}
	if env.Type != wire.InitiatingMessage {
		return nil, fmt.Errorf("n2: Release Command not InitiatingMessage (got %s)", env.Type)
	}
	if env.ProcedureCode != ProcCodeUEContextRelease {
		return nil, fmt.Errorf("n2: expected UE Context Release (41), got procedureCode=%d", env.ProcedureCode)
	}
	cmd := &genngap.UEContextReleaseCommand{}
	if err := cmd.UnmarshalAPER(env.Value); err != nil {
		return nil, fmt.Errorf("n2: UEContextReleaseCommand APER decode: %w", err)
	}
	out := &ReleaseCommand{CauseRadioNetwork: -1}
	var sawIDs, sawCause bool
	for _, ie := range cmd.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdUENGAPIDs):
			ids := ie.Value.UENGAPIDs
			if ids == nil {
				continue
			}
			switch ids.Present {
			case genngap.UENGAPIDsPresentUENGAPIDPair:
				if ids.UENGAPIDPair != nil {
					out.AMFUENGAPID = uint64(ids.UENGAPIDPair.AMFUENGAPID)
					out.RANUENGAPID = uint32(ids.UENGAPIDPair.RANUENGAPID)
					out.HasRANUEID = true
					sawIDs = true
				}
			case genngap.UENGAPIDsPresentAMFUENGAPID:
				if ids.AMFUENGAPID != nil {
					out.AMFUENGAPID = uint64(*ids.AMFUENGAPID)
					sawIDs = true
				}
			}
		case int64(genngap.IdCause):
			if ie.Value.Cause != nil {
				sawCause = true
				if ie.Value.Cause.Present == genngap.CausePresentRadioNetwork &&
					ie.Value.Cause.RadioNetwork != nil {
					out.CauseRadioNetwork = int64(*ie.Value.Cause.RadioNetwork)
				}
			}
		}
	}
	if !sawIDs {
		return nil, errors.New("n2: Release Command missing UE NGAP IDs (M, TS 38.413 §9.2.2.5)")
	}
	if !sawCause {
		return nil, errors.New("n2: Release Command missing Cause (M, TS 38.413 §9.2.2.5)")
	}
	return out, nil
}

// EncodeUEContextReleaseComplete builds the §9.2.2.6 UE CONTEXT
// RELEASE COMPLETE — the NG-RAN node's confirmation that "all related
// signalling and user data transport resources" are released
// (§8.3.3.2). Minimal mandatory shape: AMFUENGAPID + RANUENGAPID
// (both criticality ignore). The optional location/paging-assistance
// IEs don't apply to a non-3GPP access node.
//
// The elementary procedure's assigned criticality is reject
// (TS 38.413 §9.4 uEContextRelease).
func EncodeUEContextReleaseComplete(amfUEID uint64, ranUEID uint32) ([]byte, error) {
	amfID := genngap.AMFUENGAPID(amfUEID)
	ranID := genngap.RANUENGAPID(ranUEID)
	msg := &genngap.UEContextReleaseComplete{
		ProtocolIEs: []genngap.UEContextReleaseCompleteIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.UEContextReleaseCompleteIEsValue{
					Present:     genngap.UEContextReleaseCompleteIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &amfID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.UEContextReleaseCompleteIEsValue{
					Present:     genngap.UEContextReleaseCompleteIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ranID,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("n2: UEContextReleaseComplete encode: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: ProcCodeUEContextRelease,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
}
