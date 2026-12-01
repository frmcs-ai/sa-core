// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package nas

import (
	"bytes"
	"testing"

	"github.com/makemytechnology/nasgen/pkg/runtime"
)

// TestRegistrationRequestMinimal encodes then decodes a RegistrationRequest
// containing only its mandatory IEs and verifies the struct round-trips.
func TestRegistrationRequestMinimal(t *testing.T) {
	guti := &runtime.GUTI5G{
		Plmn:        runtime.PlmnId{MCC: "310", MNC: "410"},
		AmfRegionId: 0xCA,
		AmfSetId:    0x3F,
		AmfPointer:  0x05,
		TMSI5G:      0xDEADBEEF,
	}
	req := &RegistrationRequest{
		NgKSI: NASKeySetIdentifier{
			TSC:              0,
			KeySetIdentifier: 7, // no key available
		},
		RegistrationType5GS: RegistrationType5GS{
			FollowOnRequestPending: 1,
			RegistrationType:       1, // initial_registration
		},
		MobileIdentity5GS: guti,
	}

	wire, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	// Sanity: header should be EPD=0x7E, SHT=0x00, msgType=0x41.
	if len(wire) < 3 || wire[0] != 0x7E || wire[1] != 0x00 || wire[2] != 0x41 {
		t.Fatalf("bad header: %x", wire[:3])
	}

	// Dispatch through DecodeNASMessage (exercises the generated dispatcher)
	obj, err := DecodeNASMessage(wire)
	if err != nil {
		t.Fatalf("DecodeNASMessage: %v", err)
	}
	got, ok := obj.(*RegistrationRequest)
	if !ok {
		t.Fatalf("dispatcher returned wrong type: %T", obj)
	}
	if got.NgKSI.KeySetIdentifier != 7 {
		t.Errorf("NgKSI.KeySetIdentifier: got %d want 7", got.NgKSI.KeySetIdentifier)
	}
	if got.RegistrationType5GS.RegistrationType != 1 {
		t.Errorf("RegistrationType: got %d want 1", got.RegistrationType5GS.RegistrationType)
	}
	g, ok := got.MobileIdentity5GS.(*runtime.GUTI5G)
	if !ok {
		t.Fatalf("MobileIdentity5GS: got %T, want *GUTI5G", got.MobileIdentity5GS)
	}
	if g.TMSI5G != 0xDEADBEEF {
		t.Errorf("TMSI: got %08X want DEADBEEF", g.TMSI5G)
	}
	if g.Plmn.MCC != "310" || g.Plmn.MNC != "410" {
		t.Errorf("PLMN round-trip: got %+v", g.Plmn)
	}

	// Re-encode and compare — codec must be stable under round-trip.
	wire2, err := got.Encode()
	if err != nil {
		t.Fatalf("re-Encode: %v", err)
	}
	if !bytes.Equal(wire, wire2) {
		t.Errorf("round-trip byte mismatch:\n  first: %x\n  second:%x", wire, wire2)
	}
}

// TestRegistrationRequestWithOptionals exercises the optional IE dispatch loop.
func TestRegistrationRequestWithOptionals(t *testing.T) {
	req := &RegistrationRequest{
		NgKSI:               NASKeySetIdentifier{KeySetIdentifier: 7},
		RegistrationType5GS: RegistrationType5GS{RegistrationType: 1},
		MobileIdentity5GS:   &runtime.NoIdentity{},
	}
	cap5g := MMCapability5G{S1Mode: 1, SGC: 1}
	req.MMCapability5G = &cap5g
	mico := MICOIndication{RAAI: 1}
	req.MICOIndication = &mico

	wire, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	obj, err := DecodeNASMessage(wire)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	got := obj.(*RegistrationRequest)
	if got.MMCapability5G == nil || got.MMCapability5G.S1Mode != 1 {
		t.Errorf("MMCapability5G S1Mode not round-tripped: %+v", got.MMCapability5G)
	}
	if got.MICOIndication == nil || got.MICOIndication.RAAI != 1 {
		t.Errorf("MICOIndication RAAI not round-tripped: %+v", got.MICOIndication)
	}
}

// TestDecodeMalformedNoPanic verifies that truncated input yields an error,
// not a panic, per TS 24.007 forward-compatibility requirements.
func TestDecodeMalformedNoPanic(t *testing.T) {
	for i := 0; i < 12; i++ {
		data := bytes.Repeat([]byte{0x7E, 0x00, 0x41}, 1)[:min(i, 3)]
		_, _ = DecodeNASMessage(data)
	}
	// Truncated mandatory MobileIdentity5GS payload
	_, err := DecodeNASMessage([]byte{0x7E, 0x00, 0x41, 0x71, 0x00, 0x02, 0xF2})
	if err == nil {
		t.Error("expected error from truncated LV-E mandatory IE")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
