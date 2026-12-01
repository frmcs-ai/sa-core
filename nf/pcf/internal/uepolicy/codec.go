// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package uepolicy encodes the UE policy delivery container the PCF
// pushes to a UE: a MANAGE UE POLICY COMMAND (TS 24.501 §D.5.1)
// carrying a UE policy section management list (§D.6.2) whose UE policy
// part is a URSP (TS 24.526 §5.2). The AMF relays it to the UE inside a
// DL NAS TRANSPORT with payload container type "UE policy container".
package uepolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// UE policy delivery service message type — TS 24.501 Table D.6.1.1.
const msgManageUEPolicyCommand = 0x01

// UE policy part type — TS 24.501 §D.6.2 (Table D.6.2.2): 1 = URSP.
const uePolicyPartTypeURSP = 0x01

// URSP traffic-descriptor component type — TS 24.526 §5.2 Table 5.2.1:
// match-all is a single-octet descriptor.
const trafficDescMatchAll = 0x01

// URSP route-selection-descriptor component types — TS 24.526 §5.2
// Table 5.2.1.
const (
	rsdCompSNSSAI = 0x01
	rsdCompDNN    = 0x04
)

// URSPRule is the minimal URSP rule the PCF delivers: match-all
// traffic mapped onto a route selection descriptor steering to (DNN,
// S-NSSAI).
type URSPRule struct {
	Precedence byte
	DNN        string
	SST        byte
	SD         []byte // 3 octets, optional
}

// ProvisionedSection is one TS 29.519 UePolicySection. UPSI is the exact
// five-octet identifier defined by TS 24.501 Annex D: three BCD PLMN octets
// followed by the two-octet UPSC. Contents is uePolicySectionInfo unchanged.
type ProvisionedSection struct {
	UPSI     []byte
	Contents []byte
}

// EncodeManageUEPolicyCommandFromSections packages provisioned UE policy
// sections without inventing a PLMN, UPSC, precedence, DNN or S-NSSAI.
func EncodeManageUEPolicyCommandFromSections(pti byte, sections []ProvisionedSection) ([]byte, error) {
	if len(sections) == 0 {
		return nil, errors.New("uepolicy: at least one provisioned section is required")
	}
	type group struct {
		plmn         []byte
		instructions [][]byte
	}
	groups := make([]group, 0, len(sections))
	groupByPLMN := make(map[string]int)
	seenUPSI := make(map[string]struct{}, len(sections))
	for index, section := range sections {
		if len(section.UPSI) != 5 || !validPLMNBCD(section.UPSI[:3]) {
			return nil, fmt.Errorf("uepolicy: section[%d] has invalid UPSI", index)
		}
		if len(section.Contents) == 0 {
			return nil, fmt.Errorf("uepolicy: section[%d] has empty uePolicySectionInfo", index)
		}
		if len(section.Contents)+4 > 65535 {
			return nil, fmt.Errorf("uepolicy: section[%d] exceeds the instruction length", index)
		}
		if _, duplicate := seenUPSI[string(section.UPSI)]; duplicate {
			return nil, fmt.Errorf("uepolicy: section[%d] repeats UPSI %x", index, section.UPSI)
		}
		seenUPSI[string(section.UPSI)] = struct{}{}
		plmnKey := string(section.UPSI[:3])
		groupIndex, exists := groupByPLMN[plmnKey]
		if !exists {
			groupIndex = len(groups)
			groupByPLMN[plmnKey] = groupIndex
			groups = append(groups, group{plmn: append([]byte(nil), section.UPSI[:3]...)})
		}
		upsc := binary.BigEndian.Uint16(section.UPSI[3:])
		groups[groupIndex].instructions = append(groups[groupIndex].instructions,
			encodeInstruction(upsc, section.Contents))
	}

	var managementList []byte
	for index := range groups {
		sublist := encodeSublist(groups[index].plmn, groups[index].instructions...)
		if len(managementList)+len(sublist) > 65535 {
			return nil, errors.New("uepolicy: policy section management list exceeds 65535 octets")
		}
		managementList = append(managementList, sublist...)
	}
	out := []byte{pti, msgManageUEPolicyCommand}
	out = append(out, be16(uint16(len(managementList)))...)
	out = append(out, managementList...)
	return out, nil
}

func validPLMNBCD(plmn []byte) bool {
	if len(plmn) != 3 {
		return false
	}
	digits := []byte{plmn[0] & 0x0f, plmn[0] >> 4, plmn[1] & 0x0f,
		plmn[2] & 0x0f, plmn[2] >> 4}
	for _, digit := range digits {
		if digit > 9 {
			return false
		}
	}
	mnc3 := plmn[1] >> 4
	return mnc3 <= 9 || mnc3 == 0x0f
}

// EncodeManageUEPolicyCommand builds the full MANAGE UE POLICY COMMAND
// message (TS 24.501 §D.5.1.1) for one PLMN, carrying the URSP as a
// single UE policy part. pti is the procedure transaction identity,
// upsc the UE policy section code, plmn the 3-octet BCD PLMN.
func EncodeManageUEPolicyCommand(pti byte, upsc uint16, plmn []byte, rule URSPRule) []byte {
	ursp := encodeURSP(rule)
	part := encodeUEPolicyPart(uePolicyPartTypeURSP, ursp) // §D.6.2 UE policy part
	instr := encodeInstruction(upsc, part)                 // §D.6.2 instruction
	sublist := encodeSublist(plmn, instr)                  // §D.6.2 sublist
	// UE policy section management list IE value = the sublist(s).
	// The IE is LV-E in the message (2-octet length + value).
	out := []byte{pti, msgManageUEPolicyCommand}
	out = append(out, be16(uint16(len(sublist)))...)
	out = append(out, sublist...)
	return out
}

// encodeSublist renders one UE policy section management sublist
// (TS 24.501 §D.6.2 Figure D.6.2.2): 2-octet length + 3-octet PLMN +
// instruction(s). The length counts the octets after the length field
// (PLMN + contents).
func encodeSublist(plmn []byte, instructions ...[]byte) []byte {
	body := make([]byte, 0, 3+len(instructions)*8)
	body = append(body, plmn...)
	for _, ins := range instructions {
		body = append(body, ins...)
	}
	out := be16(uint16(len(body)))
	return append(out, body...)
}

// encodeInstruction renders one instruction (TS 24.501 §D.6.2 Figure
// D.6.2.4): 2-octet contents length + 2-octet UPSC + UE policy section
// contents. The length counts UPSC + contents.
func encodeInstruction(upsc uint16, sectionContents []byte) []byte {
	body := make([]byte, 0, 2+len(sectionContents))
	body = append(body, be16(upsc)...)
	body = append(body, sectionContents...)
	out := be16(uint16(len(body)))
	return append(out, body...)
}

// encodeUEPolicyPart renders one UE policy part (TS 24.501 §D.6.2
// Figure D.6.2.6): 2-octet contents length + 1-octet type (low nibble)
// + contents. The length counts the type octet + contents.
func encodeUEPolicyPart(partType byte, contents []byte) []byte {
	body := make([]byte, 0, 1+len(contents))
	body = append(body, partType&0x0F)
	body = append(body, contents...)
	out := be16(uint16(len(body)))
	return append(out, body...)
}

// encodeURSP renders a URSP (TS 24.526 §5.2) with a single rule:
//
//	Precedence (1) | rule length (2) |
//	  traffic descriptor (match-all, 1 octet) |
//	  route-selection-descriptor-list length (2) | RSD
func encodeURSP(rule URSPRule) []byte {
	rsd := encodeRSD(rule)
	rsdList := be16(uint16(len(rsd)))
	rsdList = append(rsdList, rsd...)

	ruleBody := []byte{trafficDescMatchAll}
	ruleBody = append(ruleBody, rsdList...)

	out := []byte{rule.Precedence}
	out = append(out, be16(uint16(len(ruleBody)))...)
	out = append(out, ruleBody...)
	return out
}

// encodeRSD renders one route selection descriptor (TS 24.526 §5.2):
//
//	Precedence (1) | RSD length (2) | components (DNN, S-NSSAI)
func encodeRSD(rule URSPRule) []byte {
	var comps []byte
	if rule.DNN != "" {
		// DNN component: type + APN-encoded DNN (length-prefixed label
		// list, TS 23.003 §9.1). Slice-1 uses a single label.
		dnn := encodeDNN(rule.DNN)
		comps = append(comps, rsdCompDNN)
		comps = append(comps, byte(len(dnn)))
		comps = append(comps, dnn...)
	}
	if rule.SST != 0 {
		// S-NSSAI component: type + length + SST (+ SD when present).
		snssai := []byte{rule.SST}
		if len(rule.SD) == 3 {
			snssai = append(snssai, rule.SD...)
		}
		comps = append(comps, rsdCompSNSSAI)
		comps = append(comps, byte(len(snssai)))
		comps = append(comps, snssai...)
	}
	out := []byte{rule.Precedence}
	out = append(out, be16(uint16(len(comps)))...)
	out = append(out, comps...)
	return out
}

// encodeDNN renders a DNN as an APN label list (TS 23.003 §9.1): each
// dot-separated label prefixed by its length octet.
func encodeDNN(dnn string) []byte {
	var out []byte
	start := 0
	for i := 0; i <= len(dnn); i++ {
		if i == len(dnn) || dnn[i] == '.' {
			label := dnn[start:i]
			out = append(out, byte(len(label)))
			out = append(out, label...)
			start = i + 1
		}
	}
	return out
}

func be16(v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return b
}
