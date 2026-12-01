// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import "testing"

// plmn001_01 is MCC 001 / MNC 01 in the 3-octet BCD form the RAN sends
// (TS 24.008 §10.5.1.3): 0x00 0xf1 0x10.
var plmn001_01 = []byte{0x00, 0xf1, 0x10}

func ctxAt(tac []byte, cell string) *UECtx {
	return &UECtx{
		TAIPLMN:     plmn001_01,
		TAC:         tac,
		NRCGIPLMN:   plmn001_01,
		NRCellIDHex: cell,
	}
}

// The whole point of the IE: the N2 form (BCD PLMN, raw TAC octets)
// becomes the SBI form (decimal MCC/MNC, hex TAC) so the SMF can match
// it against a UPF service area.
func TestUserLocationConvertsN2FormToSBIForm(t *testing.T) {
	got := userLocationFor(ctxAt([]byte{0x00, 0x00, 0x01}, "000000010"))
	if got == nil || got.NrLocation == nil {
		t.Fatal("no UserLocation produced from a complete context")
	}
	tai := got.NrLocation.Tai
	if tai.PlmnId.Mcc != "001" || tai.PlmnId.Mnc != "01" {
		t.Fatalf("PLMN = %s/%s, want 001/01", tai.PlmnId.Mcc, tai.PlmnId.Mnc)
	}
	if tai.Tac != "000001" {
		t.Fatalf("TAC = %q, want hex 000001", tai.Tac)
	}
	if got.NrLocation.Ncgi.NrCellId != "000000010" {
		t.Fatalf("NCGI cell = %q", got.NrLocation.Ncgi.NrCellId)
	}
}

// An IE carrying a half-decoded TAI is worse than no IE: the SMF would
// prefer a UPF for a location the UE is not in, and confidently-wrong
// locality is harder to notice than blind selection.
func TestIncompleteContextProducesNoIE(t *testing.T) {
	cases := map[string]*UECtx{
		"nil context": nil,
		"no TAC":      ctxAt(nil, "000000010"),
		"no TAI PLMN": {TAC: []byte{0, 0, 1}, NRCGIPLMN: plmn001_01, NRCellIDHex: "000000010"},
		// NrLocation REQUIRES ncgi, so a TAI without a cell identity
		// cannot make a schema-valid structure — omit rather than emit
		// something the peer will reject.
		"no cell id":   ctxAt([]byte{0, 0, 1}, ""),
		"no NCGI PLMN": {TAIPLMN: plmn001_01, TAC: []byte{0, 0, 1}, NRCellIDHex: "000000010"},
	}
	for name, in := range cases {
		if got := userLocationFor(in); got != nil {
			t.Errorf("%s: produced %+v, want nil", name, got)
		}
	}
}

// Hex is rendered lowercase on both sides of the conversion so a
// service-area match stays a plain string compare.
func TestRenderingIsLowercase(t *testing.T) {
	got := userLocationFor(ctxAt([]byte{0x00, 0xA1, 0xB2}, "00000ABCD"))
	if got == nil {
		t.Fatal("no UserLocation")
	}
	if got.NrLocation.Tai.Tac != "00a1b2" {
		t.Fatalf("TAC = %q, want 00a1b2", got.NrLocation.Tai.Tac)
	}
	if got.NrLocation.Ncgi.NrCellId != "00000abcd" {
		t.Fatalf("cell = %q, want 00000abcd", got.NrLocation.Ncgi.NrCellId)
	}
}

// A 3-digit MNC must not lose its third digit — the BCD filler nibble
// is 0xf and only then is the MNC two digits.
func TestThreeDigitMNC(t *testing.T) {
	// MCC 310 / MNC 260: 0x13 0x00 0x62
	u := &UECtx{
		TAIPLMN:     []byte{0x13, 0x00, 0x62},
		TAC:         []byte{0, 0, 1},
		NRCGIPLMN:   []byte{0x13, 0x00, 0x62},
		NRCellIDHex: "000000010",
	}
	got := userLocationFor(u)
	if got == nil {
		t.Fatal("no UserLocation")
	}
	if got.NrLocation.Tai.PlmnId.Mnc != "260" {
		t.Fatalf("MNC = %q, want 260", got.NrLocation.Tai.PlmnId.Mnc)
	}
}
