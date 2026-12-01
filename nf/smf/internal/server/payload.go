// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	aper "github.com/makemytechnology/asn1go/pkg/runtime"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	ngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
)

// --- NAS builders (TS 24.501) ---

// nasAMBR converts a TS 29.571 BitRate string ("1 Gbps") into the
// TS 24.501 §9.11.4.14 Session-AMBR (unit, value) pair. Chooses the
// largest unit that represents the rate without loss.
func nasAMBR(bitRate string) (unit uint8, value uint16, err error) {
	fields := strings.Fields(bitRate)
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("nas: malformed BitRate %q", bitRate)
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, 0, fmt.Errorf("nas: malformed BitRate %q: %w", bitRate, err)
	}
	var kbps float64
	switch fields[1] {
	case "bps":
		kbps = f / 1000
	case "Kbps":
		kbps = f
	case "Mbps":
		kbps = f * 1000
	case "Gbps":
		kbps = f * 1000 * 1000
	case "Tbps":
		kbps = f * 1000 * 1000 * 1000
	default:
		return 0, 0, fmt.Errorf("nas: unknown BitRate unit %q", fields[1])
	}
	// TS 24.501 Table 9.11.4.14.1 unit ladder (1 Kbps … 256 Tbps).
	type step struct {
		unit uint8
		kbps float64
	}
	ladder := []step{
		{0x01, 1}, {0x02, 4}, {0x03, 16}, {0x04, 64}, {0x05, 256},
		{0x06, 1e3}, {0x07, 4e3}, {0x08, 16e3}, {0x09, 64e3}, {0x0A, 256e3},
		{0x0B, 1e6}, {0x0C, 4e6}, {0x0D, 16e6}, {0x0E, 64e6}, {0x0F, 256e6},
		{0x10, 1e9}, {0x11, 4e9}, {0x12, 16e9}, {0x13, 64e9}, {0x14, 256e9},
	}
	for i := len(ladder) - 1; i >= 0; i-- {
		s := ladder[i]
		v := kbps / s.kbps
		if v >= 1 && v <= 65535 && v == float64(uint16(v)) {
			return s.unit, uint16(v), nil
		}
	}
	// Fall back to the finest unit that fits, rounding down.
	for i := len(ladder) - 1; i >= 0; i-- {
		s := ladder[i]
		v := kbps / s.kbps
		if v >= 1 && v <= 65535 {
			return s.unit, uint16(v), nil
		}
	}
	return 0, 0, fmt.Errorf("nas: BitRate %q not representable as Session-AMBR", bitRate)
}

// defaultQoSRule builds the TS 24.501 §9.11.4.13 QoS rules IE value:
// one "create new QoS rule" default rule (DQR=1) with a single
// match-all packet filter (component type 0x01, §9.11.4.13
// table: "Match-all type"), lowest evaluation precedence, and the
// operator-configured default QFI.
func defaultQoSRule(qfi uint8) []byte {
	rule := []byte{
		// Rule contents after QRI+length:
		// op "create new"(001)<<5 | DQR(1)<<4 | filters(1)
		0b001<<5 | 1<<4 | 1,
		// packet filter: direction bidirectional(11)<<4 | id 1
		0b11<<4 | 1,
		// length of packet filter contents
		1,
		// match-all component
		0x01,
		// QoS rule precedence (255 = evaluated last)
		255,
		// spare(0) segregation(0) QFI
		qfi & 0x3F,
	}
	out := []byte{
		1,                  // QRI — QoS rule identifier 1
		0, byte(len(rule)), // length of QoS rule (2 octets)
	}
	return append(out, rule...)
}

// buildEstablishmentAccept renders the PDU SESSION ESTABLISHMENT
// ACCEPT (TS 24.501 §8.3.2) for an IPv4 session. flows carries the
// dedicated QoS flows bound from establishment-time PCC rules: each
// adds a "create new QoS rule" entry to the Authorized QoS rules IE
// (§9.11.4.13) and a QoS flow description (§9.11.4.12). eapSuccess,
// when non-empty, is the DN's EAP-success carried in the EAP message
// IE (§9.11.2.2) after secondary authentication (§6.3.1.1 a). An
// empty flows list + nil eapSuccess yields the exact
// single-default-rule legacy message.
func buildEstablishmentAccept(psi, pti uint8, ueIP netip.Addr, ambrUL, ambrDL string,
	dnn string, snssai *common.Snssai, flows []QoSFlow, eapSuccess []byte,
	pcscf []netip.Addr, defaultQFI uint8) ([]byte, error) {
	if defaultQFI < 1 || defaultQFI > 63 {
		return nil, fmt.Errorf("nas: default QFI must be configured in 1..63")
	}
	// TS 24.501 v19.6.2 §8.3.2.5 requires the S-NSSAI in a
	// non-emergency Establishment Accept when the SMF received it from the
	// AMF.  Clause 9.11.2.8 says the value is SST followed by the optional
	// three-octet SD; the generated TLV encoder supplies IEI 0x22/length.
	// A nil S-NSSAI means the AMF did not supply the conditional field, so
	// this builder must not invent a slice value.
	var snssaiIE *nas.SNSSAI
	if snssai != nil {
		if snssai.Sst < 0 || snssai.Sst > 255 {
			return nil, fmt.Errorf("nas: selected S-NSSAI has an invalid SST")
		}
		valueBytes := []byte{byte(snssai.Sst)}
		if snssai.Sd != nil {
			sd := strings.TrimSpace(*snssai.Sd)
			if len(sd) != 6 {
				return nil, fmt.Errorf("nas: selected S-NSSAI SD %q must be six hexadecimal digits", sd)
			}
			// TS 23.003 V19.6.0 §28.4.2: FFFFFF is the reserved "no SD value
			// associated with the SST"; no-SD is signalled by OMITTING the SD
			// octets, so the encoder must never emit FFFFFF as a literal SD.
			if strings.EqualFold(sd, "ffffff") {
				return nil, fmt.Errorf("nas: selected S-NSSAI SD FFFFFF is the reserved no-SD value and must be omitted (TS 23.003 §28.4.2)")
			}
			value, err := strconv.ParseUint(sd, 16, 24)
			if err != nil {
				return nil, fmt.Errorf("nas: selected S-NSSAI SD %q is invalid: %w", sd, err)
			}
			valueBytes = append(valueBytes, byte(value>>16), byte(value>>8), byte(value))
		}
		snssaiIE = &nas.SNSSAI{Value: valueBytes}
	}
	unitUL, valUL, err := nasAMBR(ambrUL)
	if err != nil {
		return nil, err
	}
	unitDL, valDL, err := nasAMBR(ambrDL)
	if err != nil {
		return nil, err
	}
	ip4 := ueIP.As4()
	// PDU address IE value (TS 24.501 §9.11.4.10): PDU session type
	// value IPv4 (001) + the address.
	pduAddr := append([]byte{0x01}, ip4[:]...)
	dnnIE := nas.DNN{Value: dnn}

	qosRules := defaultQoSRule(defaultQFI)
	var qosFlowDescs []byte
	if len(flows) > 0 {
		extraRules, extraDescs, err := nasQoSRuleOps(flows, nil)
		if err != nil {
			return nil, err
		}
		qosRules = append(qosRules, extraRules...)
		qosFlowDescs = extraDescs
	}

	accept := &nas.PDUSessionEstablishmentAccept{
		PDUSessionID:           psi,
		PTI:                    pti,
		SelectedPDUSessionType: nas.PDUSessionType{Value: 1}, // IPv4 (§9.11.4.11)
		SelectedSSCMode:        nas.SSCMode{Value: 1},        // SSC mode 1 (§9.11.4.16)
		AuthorizedQoSRules:     nas.AuthorizedQoSRules{Value: qosRules},
		SessionAMBR: nas.SessionAMBR{
			UnitUL: unitUL, SessionAMBRUL: valUL,
			UnitDL: unitDL, SessionAMBRDL: valDL,
		},
		PDUAddress: &nas.PDUAddress{Value: pduAddr},
		SNSSAI:     snssaiIE,
		DNN:        &dnnIE,
	}
	if len(qosFlowDescs) > 0 {
		accept.AuthorizedQoSFlowDescriptions = &nas.AuthorizedQoSFlowDescriptions{Value: qosFlowDescs}
	}
	if len(eapSuccess) > 0 {
		accept.EAPMessage = &nas.EAPMessage{Value: eapSuccess}
	}
	// P-CSCF discovery for an IMS/MCX DNN (TS 23.501 §5.16.3.10): the
	// SMF hands the UE the IMS entry point in the ePCO IE (TS 24.501
	// §9.11.4.1). Only emitted when the DNN has P-CSCF addresses
	// configured — otherwise the message stays byte-identical.
	if epco := buildIMSePCO(pcscf, nil); epco != nil {
		accept.ExtendedProtocolConfigurationOptions = &nas.ExtendedProtocolConfigurationOptions{Value: epco}
	}
	return accept.Encode()
}

// buildAuthenticationCommand renders the PDU SESSION AUTHENTICATION
// COMMAND (TS 24.501 §8.3.4) carrying the DN's EAP-request in the
// EAP message IE (§9.11.2.2). PTI is 0 — §6.3.1.2.1: "The SMF shall
// set the PTI IE ... to 'No procedure transaction identity
// assigned'". Supervised with T3590 (§6.3.1.2.1).
func buildAuthenticationCommand(psi uint8, eapRequest []byte) ([]byte, error) {
	cmd := &nas.PDUSessionAuthenticationCommand{
		PDUSessionID: psi,
		PTI:          0,
		EAPMessage:   nas.EAPMessage{Value: eapRequest},
	}
	return cmd.Encode()
}

// buildEstablishmentReject renders the PDU SESSION ESTABLISHMENT
// REJECT (TS 24.501 §8.3.3) with the given 5GSM cause (§9.11.4.2)
// and, when non-empty, the DN's EAP-failure in the EAP message IE —
// the §6.3.1.1 b) shape for a failed secondary authentication
// (cause #29 "user authentication or authorization failed").
func buildEstablishmentReject(psi, pti, cause uint8, eapFailure []byte) ([]byte, error) {
	rej := &nas.PDUSessionEstablishmentReject{
		PDUSessionID: psi,
		PTI:          pti,
		Cause5GSM:    nas.FiveGSMCause{Value: cause},
	}
	if len(eapFailure) > 0 {
		rej.EAPMessage = &nas.EAPMessage{Value: eapFailure}
	}
	return rej.Encode()
}

// buildModificationCommand renders the PDU SESSION MODIFICATION
// COMMAND (TS 24.501 §8.3.9) carrying the re-authorized Session-AMBR
// (§9.11.4.14) and — when the policy change binds/unbinds dedicated
// QoS flows — the Authorized QoS rules IE (§9.11.4.13, qosRules) and
// QoS flow descriptions IE (§9.11.4.12, qosFlowDescs). Nil rule/desc
// values keep the message byte-identical to the AMBR-only legacy
// shape. The SMF sends it as the N1 SM payload of an
// Namf_Communication N1N2MessageTransfer and supervises the exchange
// with T3591 (TS 24.501 §6.3.2.2).
func buildModificationCommand(psi, pti uint8, ambrUL, ambrDL string, qosRules, qosFlowDescs []byte) ([]byte, error) {
	unitUL, valUL, err := nasAMBR(ambrUL)
	if err != nil {
		return nil, err
	}
	unitDL, valDL, err := nasAMBR(ambrDL)
	if err != nil {
		return nil, err
	}
	cmd := &nas.PDUSessionModificationCommand{
		PDUSessionID: psi,
		PTI:          pti,
		SessionAMBR: &nas.SessionAMBR{
			UnitUL: unitUL, SessionAMBRUL: valUL,
			UnitDL: unitDL, SessionAMBRDL: valDL,
		},
	}
	if len(qosRules) > 0 {
		cmd.AuthorizedQoSRules = &nas.AuthorizedQoSRules{Value: qosRules}
	}
	if len(qosFlowDescs) > 0 {
		cmd.AuthorizedQoSFlowDescriptions = &nas.AuthorizedQoSFlowDescriptions{Value: qosFlowDescs}
	}
	return cmd.Encode()
}

// buildModificationReject renders the PDU SESSION MODIFICATION REJECT
// (TS 24.501 §8.3.8) with the given 5GSM cause (§9.11.4.2) — the SMF's
// answer declining a UE-requested PDU session modification
// (§6.4.2.4.1). pti is the PTI the UE allocated in the PDU SESSION
// MODIFICATION REQUEST, echoed back so the UE can correlate the reject
// with its outstanding procedure and stop timer T3581. No network-side
// supervision timer is armed for the reject.
func buildModificationReject(psi, pti, cause uint8) ([]byte, error) {
	rej := &nas.PDUSessionModificationReject{
		PDUSessionID: psi,
		PTI:          pti,
		Cause5GSM:    nas.FiveGSMCause{Value: cause},
	}
	return rej.Encode()
}

// buildReleaseCommand renders the PDU SESSION RELEASE COMMAND
// (TS 24.501 §8.3.14) with the given 5GSM cause (§9.11.4.2).
// Supervised with T3592 (TS 24.501 §6.3.3.2).
func buildReleaseCommand(psi, pti, cause uint8) ([]byte, error) {
	cmd := &nas.PDUSessionReleaseCommand{
		PDUSessionID: psi,
		PTI:          pti,
		Cause5GSM:    nas.FiveGSMCause{Value: cause},
	}
	return cmd.Encode()
}

// --- N2 builders (TS 38.413) ---

// buildSetupRequestTransfer renders the PDU Session Resource Setup
// Request Transfer (TS 38.413 §9.3.4.1): session AMBR, the UPF's
// uplink NG-U tunnel endpoint, PDU session type and one QoS flow.
func buildSetupRequestTransfer(ambrULbps, ambrDLbps uint64, n3Addr netip.Addr, n3TEID uint32, fiveQI int, arpLevel int, qfi int) ([]byte, error) {
	n3ip := n3Addr.As4()
	teid := ngap.GTPTEID{byte(n3TEID >> 24), byte(n3TEID >> 16), byte(n3TEID >> 8), byte(n3TEID)}
	tla := ngap.TransportLayerAddress(aper.BitString{Bytes: n3ip[:], BitLength: 32})

	pduType := ngap.PDUSessionTypeIpv4
	transfer := &ngap.PDUSessionResourceSetupRequestTransfer{
		ProtocolIEs: []ngap.PDUSessionResourceSetupRequestTransferIEsEntry{
			{
				Id:          ngap.ProtocolIEID(ngap.IdPDUSessionAggregateMaximumBitRate),
				Criticality: ngap.CriticalityReject,
				Value: ngap.PDUSessionResourceSetupRequestTransferIEsValue{
					Present: ngap.PDUSessionResourceSetupRequestTransferIEsValuePresentPDUSessionAggregateMaximumBitRate,
					PDUSessionAggregateMaximumBitRate: &ngap.PDUSessionAggregateMaximumBitRate{
						PDUSessionAggregateMaximumBitRateDL: ngap.BitRate(ambrDLbps),
						PDUSessionAggregateMaximumBitRateUL: ngap.BitRate(ambrULbps),
					},
				},
			},
			{
				Id:          ngap.ProtocolIEID(ngap.IdULNGUUPTNLInformation),
				Criticality: ngap.CriticalityReject,
				Value: ngap.PDUSessionResourceSetupRequestTransferIEsValue{
					Present: ngap.PDUSessionResourceSetupRequestTransferIEsValuePresentUPTransportLayerInformation,
					UPTransportLayerInformation: &ngap.UPTransportLayerInformation{
						Present: ngap.UPTransportLayerInformationPresentGTPTunnel,
						GTPTunnel: &ngap.GTPTunnel{
							TransportLayerAddress: tla,
							GTPTEID:               teid,
						},
					},
				},
			},
			{
				Id:          ngap.ProtocolIEID(ngap.IdPDUSessionType),
				Criticality: ngap.CriticalityReject,
				Value: ngap.PDUSessionResourceSetupRequestTransferIEsValue{
					Present:        ngap.PDUSessionResourceSetupRequestTransferIEsValuePresentPDUSessionType,
					PDUSessionType: &pduType,
				},
			},
			{
				Id:          ngap.ProtocolIEID(ngap.IdQosFlowSetupRequestList),
				Criticality: ngap.CriticalityReject,
				Value: ngap.PDUSessionResourceSetupRequestTransferIEsValue{
					Present: ngap.PDUSessionResourceSetupRequestTransferIEsValuePresentQosFlowSetupRequestList,
					QosFlowSetupRequestList: &ngap.QosFlowSetupRequestList{
						{
							QosFlowIdentifier: ngap.QosFlowIdentifier(qfi),
							QosFlowLevelQosParameters: ngap.QosFlowLevelQosParameters{
								QosCharacteristics: ngap.QosCharacteristics{
									Present: ngap.QosCharacteristicsPresentNonDynamic5QI,
									NonDynamic5QI: &ngap.NonDynamic5QIDescriptor{
										FiveQI: ngap.FiveQI(fiveQI),
									},
								},
								AllocationAndRetentionPriority: ngap.AllocationAndRetentionPriority{
									PriorityLevelARP:        ngap.PriorityLevelARP(arpLevel),
									PreEmptionCapability:    ngap.PreEmptionCapabilityShallNotTriggerPreEmption,
									PreEmptionVulnerability: ngap.PreEmptionVulnerabilityNotPreEmptable,
								},
							},
						},
					},
				},
			},
		},
	}
	return transfer.MarshalAPER()
}

// flowARP renders the Allocation and Retention Priority (TS 38.413
// §9.3.1.19) for one dedicated QoS flow from the PCC rule's QosData
// "arp" (TS 29.512 §5.6.2.8 → TS 23.501 §5.7.2.2): the per-flow
// priority level (1..15, 1 highest) with the PCF's pre-emption
// capability/vulnerability carried verbatim. A rule whose QosData had
// no ARP (ArpLevel 0) falls back to the session-level ARP with the
// conservative flags — shall-not-trigger-pre-emption and
// not-pre-emptable — preserving the pre-MC behaviour.
func flowARP(f QoSFlow, sessionARP int) ngap.AllocationAndRetentionPriority {
	if f.ArpLevel == 0 {
		return ngap.AllocationAndRetentionPriority{
			PriorityLevelARP:        ngap.PriorityLevelARP(sessionARP),
			PreEmptionCapability:    ngap.PreEmptionCapabilityShallNotTriggerPreEmption,
			PreEmptionVulnerability: ngap.PreEmptionVulnerabilityNotPreEmptable,
		}
	}
	arp := ngap.AllocationAndRetentionPriority{
		PriorityLevelARP:        ngap.PriorityLevelARP(f.ArpLevel),
		PreEmptionCapability:    ngap.PreEmptionCapabilityShallNotTriggerPreEmption,
		PreEmptionVulnerability: ngap.PreEmptionVulnerabilityNotPreEmptable,
	}
	if f.PreemptCap {
		arp.PreEmptionCapability = ngap.PreEmptionCapabilityMayTriggerPreEmption
	}
	if f.PreemptVuln {
		arp.PreEmptionVulnerability = ngap.PreEmptionVulnerabilityPreEmptable
	}
	return arp
}

// buildModifyRequestTransfer renders the PDU Session Resource Modify
// Request Transfer (TS 38.413 §9.3.4.3) for a dedicated-QoS-flow
// change: the current session AMBR, the QoS Flow Add or Modify
// Request List (one item per created/replaced flow with QoS flow
// level QoS parameters — 5QI + ARP, plus GBR QoS Flow Information for
// GBR flows) and the QoS Flow to Release List (QoS Flow List with
// Cause, §9.3.1.13; cause nas/normal-release — the PCC rule was
// removed by policy, not by an error). Criticalities per the §9.3.4.3
// table (all three IEs: reject).
//
// A flow replaced under the same QFI must appear in the add-or-modify
// list only: TS 38.413 §8.2.3.2 has the NG-RAN "overwrite the content
// of the full QoS Flow Add or Modify Request Item" for an existing
// QFI, and §8.2.3.4 makes the same QFI in both lists a failure case —
// the caller enforces the split via n2FlowLists.
func buildModifyRequestTransfer(ambrULbps, ambrDLbps uint64, adds, releases []QoSFlow, arpLevel int) ([]byte, error) {
	ies := []ngap.PDUSessionResourceModifyRequestTransferIEsEntry{
		{
			Id:          ngap.ProtocolIEID(ngap.IdPDUSessionAggregateMaximumBitRate),
			Criticality: ngap.CriticalityReject,
			Value: ngap.PDUSessionResourceModifyRequestTransferIEsValue{
				Present: ngap.PDUSessionResourceModifyRequestTransferIEsValuePresentPDUSessionAggregateMaximumBitRate,
				PDUSessionAggregateMaximumBitRate: &ngap.PDUSessionAggregateMaximumBitRate{
					PDUSessionAggregateMaximumBitRateDL: ngap.BitRate(ambrDLbps),
					PDUSessionAggregateMaximumBitRateUL: ngap.BitRate(ambrULbps),
				},
			},
		},
	}
	if len(adds) > 0 {
		var list ngap.QosFlowAddOrModifyRequestList
		for _, f := range adds {
			params := ngap.QosFlowLevelQosParameters{
				QosCharacteristics: ngap.QosCharacteristics{
					Present: ngap.QosCharacteristicsPresentNonDynamic5QI,
					NonDynamic5QI: &ngap.NonDynamic5QIDescriptor{
						FiveQI: ngap.FiveQI(f.FiveQI),
					},
				},
				AllocationAndRetentionPriority: flowARP(f, arpLevel),
			}
			// GBR QoS Flow Information — mandatory companion of the QoS
			// flow level QoS parameters for a GBR flow (TS 38.413
			// §8.2.3.4: parameters without it fail the flow). MFBR falls
			// back to the GFBR when the PCC rule carried no MBR.
			if f.GbrUL != "" || f.GbrDL != "" {
				mbrUL, mbrDL := f.MbrUL, f.MbrDL
				if mbrUL == "" {
					mbrUL = f.GbrUL
				}
				if mbrDL == "" {
					mbrDL = f.GbrDL
				}
				params.GBRQosInformation = &ngap.GBRQosInformation{
					MaximumFlowBitRateDL:    ngap.BitRate(bpsFromBitRate(mbrDL)),
					MaximumFlowBitRateUL:    ngap.BitRate(bpsFromBitRate(mbrUL)),
					GuaranteedFlowBitRateDL: ngap.BitRate(bpsFromBitRate(f.GbrDL)),
					GuaranteedFlowBitRateUL: ngap.BitRate(bpsFromBitRate(f.GbrUL)),
				}
			}
			list = append(list, ngap.QosFlowAddOrModifyRequestItem{
				QosFlowIdentifier:         ngap.QosFlowIdentifier(f.QFI),
				QosFlowLevelQosParameters: &params,
			})
		}
		ies = append(ies, ngap.PDUSessionResourceModifyRequestTransferIEsEntry{
			Id:          ngap.ProtocolIEID(ngap.IdQosFlowAddOrModifyRequestList),
			Criticality: ngap.CriticalityReject,
			Value: ngap.PDUSessionResourceModifyRequestTransferIEsValue{
				Present:                       ngap.PDUSessionResourceModifyRequestTransferIEsValuePresentQosFlowAddOrModifyRequestList,
				QosFlowAddOrModifyRequestList: &list,
			},
		})
	}
	if len(releases) > 0 {
		var list ngap.QosFlowListWithCause
		for _, f := range releases {
			rel := ngap.CauseNasNormalRelease
			list = append(list, ngap.QosFlowWithCauseItem{
				QosFlowIdentifier: ngap.QosFlowIdentifier(f.QFI),
				Cause:             ngap.Cause{Present: ngap.CausePresentNas, Nas: &rel},
			})
		}
		ies = append(ies, ngap.PDUSessionResourceModifyRequestTransferIEsEntry{
			Id:          ngap.ProtocolIEID(ngap.IdQosFlowToReleaseList),
			Criticality: ngap.CriticalityReject,
			Value: ngap.PDUSessionResourceModifyRequestTransferIEsValue{
				Present:              ngap.PDUSessionResourceModifyRequestTransferIEsValuePresentQosFlowListWithCause,
				QosFlowListWithCause: &list,
			},
		})
	}
	transfer := &ngap.PDUSessionResourceModifyRequestTransfer{ProtocolIEs: ies}
	return transfer.MarshalAPER()
}

// parseModifyResponseTransfer extracts the per-flow outcome from the
// PDU Session Resource Modify Response Transfer (TS 38.413 §9.3.4.4):
// the QoS Flow Add or Modify Response List carries the QFIs the gNB
// set up / modified; the QoS Flow Failed to Add or Modify List the
// QFIs it refused (and, per §8.2.3.2, fell back to the pre-request
// configuration for).
func parseModifyResponseTransfer(raw []byte) (accepted, failed []uint8, err error) {
	var t ngap.PDUSessionResourceModifyResponseTransfer
	if err := t.UnmarshalAPER(raw); err != nil {
		return nil, nil, fmt.Errorf("n2: decode modify response transfer: %w", err)
	}
	if t.QosFlowAddOrModifyResponseList != nil {
		for _, item := range *t.QosFlowAddOrModifyResponseList {
			accepted = append(accepted, uint8(item.QosFlowIdentifier))
		}
	}
	if t.QosFlowFailedToAddOrModifyList != nil {
		for _, item := range *t.QosFlowFailedToAddOrModifyList {
			failed = append(failed, uint8(item.QosFlowIdentifier))
		}
	}
	return accepted, failed, nil
}

// parseModifyUnsuccessfulTransfer renders the failure cause of a PDU
// Session Resource Modify Unsuccessful Transfer (TS 38.413 §9.3.4.17)
// for the log — the whole per-session transfer was rejected.
func parseModifyUnsuccessfulTransfer(raw []byte) (string, error) {
	var t ngap.PDUSessionResourceModifyUnsuccessfulTransfer
	if err := t.UnmarshalAPER(raw); err != nil {
		return "", fmt.Errorf("n2: decode modify unsuccessful transfer: %w", err)
	}
	c := t.Cause
	switch c.Present {
	case ngap.CausePresentRadioNetwork:
		if c.RadioNetwork != nil {
			return fmt.Sprintf("radioNetwork(%d)", int64(*c.RadioNetwork)), nil
		}
	case ngap.CausePresentTransport:
		if c.Transport != nil {
			return fmt.Sprintf("transport(%d)", int64(*c.Transport)), nil
		}
	case ngap.CausePresentNas:
		if c.Nas != nil {
			return fmt.Sprintf("nas(%d)", int64(*c.Nas)), nil
		}
	case ngap.CausePresentProtocol:
		if c.Protocol != nil {
			return fmt.Sprintf("protocol(%d)", int64(*c.Protocol)), nil
		}
	case ngap.CausePresentMisc:
		if c.Misc != nil {
			return fmt.Sprintf("misc(%d)", int64(*c.Misc)), nil
		}
	}
	return fmt.Sprintf("causeGroup(%d)", c.Present), nil
}

// parseSetupResponseTransfer extracts the gNB's downlink NG-U
// endpoint from the PDU Session Resource Setup Response Transfer
// (TS 38.413 §9.3.4.2).
func parseSetupResponseTransfer(raw []byte) (gnbAddr netip.Addr, gnbTEID uint32, err error) {
	var transfer ngap.PDUSessionResourceSetupResponseTransfer
	if err := transfer.UnmarshalAPER(raw); err != nil {
		return netip.Addr{}, 0, fmt.Errorf("n2: decode setup response transfer: %w", err)
	}
	tnl := transfer.DLQosFlowPerTNLInformation.UPTransportLayerInformation
	if tnl.Present != ngap.UPTransportLayerInformationPresentGTPTunnel || tnl.GTPTunnel == nil {
		return netip.Addr{}, 0, fmt.Errorf("n2: setup response transfer without GTP tunnel")
	}
	t := tnl.GTPTunnel
	if len(t.GTPTEID) != 4 {
		return netip.Addr{}, 0, fmt.Errorf("n2: GTP-TEID length %d, want 4", len(t.GTPTEID))
	}
	teid := uint32(t.GTPTEID[0])<<24 | uint32(t.GTPTEID[1])<<16 | uint32(t.GTPTEID[2])<<8 | uint32(t.GTPTEID[3])
	bs := aper.BitString(t.TransportLayerAddress)
	if bs.BitLength != 32 || len(bs.Bytes) < 4 {
		return netip.Addr{}, 0, fmt.Errorf("n2: transport layer address is not IPv4 (%d bits)", bs.BitLength)
	}
	return netip.AddrFrom4([4]byte(bs.Bytes[:4])), teid, nil
}
