// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package uepolicy

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// TestEncodeManageUEPolicyCommand decodes the encoded container back
// through its length-delimited layers (TS 24.501 §D.6.2) and checks the
// URSP part reaches the DNN + S-NSSAI the rule specified.
func TestEncodeManageUEPolicyCommand(t *testing.T) {
	plmn := []byte{0x00, 0xf1, 0x10}
	rule := URSPRule{Precedence: 5, DNN: "internet", SST: 1, SD: []byte{0x01, 0x02, 0x03}}
	msg := EncodeManageUEPolicyCommand(0x07, 0x1234, plmn, rule)

	// Message header: PTI + message type.
	if msg[0] != 0x07 {
		t.Fatalf("PTI = %#x, want 0x07", msg[0])
	}
	if msg[1] != msgManageUEPolicyCommand {
		t.Fatalf("msgType = %#x, want MANAGE UE POLICY COMMAND", msg[1])
	}
	// UE policy section management list (LV-E: 2-octet len + value).
	listLen := int(binary.BigEndian.Uint16(msg[2:4]))
	list := msg[4:]
	if len(list) != listLen {
		t.Fatalf("list length field %d != actual %d", listLen, len(list))
	}

	// Sublist: 2-octet len + 3-octet PLMN + instructions.
	subLen := int(binary.BigEndian.Uint16(list[0:2]))
	sub := list[2 : 2+subLen]
	if string(sub[0:3]) != string(plmn) {
		t.Fatalf("sublist PLMN = % x, want % x", sub[0:3], plmn)
	}

	// Instruction: 2-octet len + 2-octet UPSC + section contents.
	instr := sub[3:]
	insLen := int(binary.BigEndian.Uint16(instr[0:2]))
	insBody := instr[2 : 2+insLen]
	if upsc := binary.BigEndian.Uint16(insBody[0:2]); upsc != 0x1234 {
		t.Fatalf("UPSC = %#x, want 0x1234", upsc)
	}
	section := insBody[2:]

	// UE policy part: 2-octet len + 1-octet type + contents (URSP).
	partLen := int(binary.BigEndian.Uint16(section[0:2]))
	part := section[2 : 2+partLen]
	if part[0]&0x0F != uePolicyPartTypeURSP {
		t.Fatalf("part type = %#x, want URSP", part[0]&0x0F)
	}
	ursp := part[1:]

	// URSP rule: precedence + 2-octet len + [match-all][rsd-list].
	if ursp[0] != 5 {
		t.Fatalf("URSP rule precedence = %d, want 5", ursp[0])
	}
	ruleLen := int(binary.BigEndian.Uint16(ursp[1:3]))
	ruleBody := ursp[3 : 3+ruleLen]
	if ruleBody[0] != trafficDescMatchAll {
		t.Fatalf("traffic descriptor = %#x, want match-all", ruleBody[0])
	}
	rsdListLen := int(binary.BigEndian.Uint16(ruleBody[1:3]))
	rsd := ruleBody[3 : 3+rsdListLen]

	// RSD: precedence + 2-octet len + components.
	comps := rsd[3:]
	foundDNN, foundSNSSAI := false, false
	for i := 0; i < len(comps); {
		ctype := comps[i]
		clen := int(comps[i+1])
		cval := comps[i+2 : i+2+clen]
		switch ctype {
		case rsdCompDNN:
			// DNN label list: length-prefixed "internet".
			if string(cval[1:1+cval[0]]) == "internet" {
				foundDNN = true
			}
		case rsdCompSNSSAI:
			if cval[0] == 1 {
				foundSNSSAI = true
			}
		}
		i += 2 + clen
	}
	if !foundDNN {
		t.Fatal("URSP RSD did not carry DNN=internet")
	}
	if !foundSNSSAI {
		t.Fatal("URSP RSD did not carry S-NSSAI sst=1")
	}
}

func TestEncodeManageUEPolicyCommandFromSectionsPreservesProvisionedValues(t *testing.T) {
	first := ProvisionedSection{
		UPSI: []byte{0x13, 0x00, 0x62, 0x12, 0x34}, Contents: []byte{0, 2, 1, 0xaa},
	}
	second := ProvisionedSection{
		UPSI: []byte{0x13, 0x00, 0x62, 0x56, 0x78}, Contents: []byte{0, 2, 1, 0xbb},
	}
	message, err := EncodeManageUEPolicyCommandFromSections(9, []ProvisionedSection{first, second})
	if err != nil {
		t.Fatalf("EncodeManageUEPolicyCommandFromSections: %v", err)
	}
	if message[0] != 9 || message[1] != msgManageUEPolicyCommand {
		t.Fatalf("unexpected message header: % x", message[:2])
	}
	if !bytes.Contains(message, []byte{0x12, 0x34, 0, 2, 1, 0xaa}) ||
		!bytes.Contains(message, []byte{0x56, 0x78, 0, 2, 1, 0xbb}) {
		t.Fatalf("provisioned UPSC/section bytes were not preserved: % x", message)
	}
	if count := bytes.Count(message, []byte{0x13, 0x00, 0x62}); count != 1 {
		t.Fatalf("same-PLMN sections were not grouped into one sublist: count=%d", count)
	}
}

func TestEncodeManageUEPolicyCommandFromSectionsFailsClosed(t *testing.T) {
	valid := ProvisionedSection{UPSI: []byte{0x13, 0x00, 0x62, 0, 1}, Contents: []byte{1}}
	for name, sections := range map[string][]ProvisionedSection{
		"absent":        nil,
		"short UPSI":    {{UPSI: []byte{1, 2}, Contents: []byte{1}}},
		"invalid BCD":   {{UPSI: []byte{0xaa, 0, 0, 0, 1}, Contents: []byte{1}}},
		"empty content": {{UPSI: valid.UPSI}},
		"duplicate":     {valid, valid},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := EncodeManageUEPolicyCommandFromSections(1, sections); err == nil {
				t.Fatal("invalid provisioned sections were accepted")
			}
		})
	}
}
