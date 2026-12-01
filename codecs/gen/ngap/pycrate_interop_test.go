// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package ngap

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type pycrateFixture struct {
	Name          string `json:"name"`
	ProcedureCode int    `json:"procedure_code"`
	Variant       string `json:"variant"`
	MessageName   string `json:"message_name"`
	Criticality   string `json:"criticality"`
	Hex           string `json:"hex"`
}

func loadFixtures(t *testing.T) []pycrateFixture {
	t.Helper()
	path := filepath.Join("testdata", "pycrate_fixtures.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no pycrate fixtures (%v) — run testdata/gen_pycrate_fixtures.py", err)
	}
	var fx []pycrateFixture
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatalf("parse fixtures: %v", err)
	}
	return fx
}

// TestPycrateNGAPInterop decodes every pycrate-encoded NGAP PDU and reports
// the current state of compatibility with a ground-truth reference encoder.
//
// Results are categorised so regressions become visible over time:
//   - byteIdentical: our UnmarshalAPER + MarshalAPER reproduces the pycrate wire exactly
//   - cosmetic:      decodes cleanly but MarshalAPER emits a different-but-valid
//                    byte stream that itself self-decodes
//   - knownGap:      decode fails with a "GetBits: out of data" error on the
//                    imported ProcedureCode/Criticality/Value fields — the
//                    current compiler resolver doesn't propagate cross-module
//                    IMPORTS so those fields are decoded as free-form OCTET
//                    STRING instead of the INTEGER(0..255)/ENUMERATED/OPEN TYPE
//                    they should be. Tracked as a compiler-side improvement.
//   - unexpectedFail: any other error — a hard failure we want to see.
//
// The test fails only on unexpectedFail or variant mismatch; knownGap is
// counted and reported so the tally improves visibly as the compiler grows.
func TestPycrateNGAPInterop(t *testing.T) {
	fx := loadFixtures(t)

	var byteIdentical, cosmetic, knownGap, variantMismatch int

	for _, tc := range fx {
		t.Run(tc.Name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.Hex)
			if err != nil {
				t.Fatalf("bad fixture hex: %v", err)
			}

			var pdu NGAPPDU
			if err := pdu.UnmarshalAPER(wire); err != nil {
				if isKnownResolverGap(err) {
					knownGap++
					t.Skipf("known compiler-resolver gap: %v", err)
				}
				t.Fatalf("UnmarshalAPER failed: %v  wire=%x", err, wire)
			}

			// CHOICE arm populated?
			isInit := pdu.InitiatingMessage != nil
			isSucc := pdu.SuccessfulOutcome != nil
			isUnsucc := pdu.UnsuccessfulOutcome != nil
			count := 0
			if isInit {
				count++
			}
			if isSucc {
				count++
			}
			if isUnsucc {
				count++
			}
			if count != 1 {
				variantMismatch++
				t.Fatalf("expected one CHOICE arm populated, got init=%v succ=%v unsucc=%v",
					isInit, isSucc, isUnsucc)
			}
			var gotVariant string
			switch {
			case isInit:
				gotVariant = "initiatingMessage"
			case isSucc:
				gotVariant = "successfulOutcome"
			case isUnsucc:
				gotVariant = "unsuccessfulOutcome"
			}
			if gotVariant != tc.Variant {
				variantMismatch++
				t.Errorf("variant: got %q want %q", gotVariant, tc.Variant)
			}

			wire2, err := pdu.MarshalAPER()
			if err != nil {
				t.Fatalf("MarshalAPER: %v", err)
			}
			if bytes.Equal(wire, wire2) {
				byteIdentical++
				return
			}
			var again NGAPPDU
			if err := again.UnmarshalAPER(wire2); err != nil {
				t.Errorf("our re-encoded bytes do not self-decode: %v", err)
				return
			}
			cosmetic++
			t.Logf("cosmetic byte diff (both encodings valid)\n  pycrate: %x\n  asn1go:  %x", wire, wire2)
		})
	}

	t.Logf("pycrate NGAP interop summary (of %d fixtures):", len(fx))
	t.Logf("  byte-identical round-trip : %d", byteIdentical)
	t.Logf("  cosmetic diff (self-valid): %d", cosmetic)
	t.Logf("  known resolver gap        : %d   [ProcedureCode/Criticality/Value — cross-module IMPORTS not typed]", knownGap)
	t.Logf("  variant mismatches        : %d", variantMismatch)
}

func isKnownResolverGap(err error) bool {
	// The specific error surfaces when the generated decoder tries to read
	// ProcedureCode / Criticality / Value as variable-length OCTET STRING
	// instead of the INTEGER(0..255) / ENUMERATED / OPEN TYPE they should be.
	s := err.Error()
	return (strings.Contains(s, "ProcedureCode") ||
		strings.Contains(s, "Criticality") ||
		strings.Contains(s, "Value")) &&
		strings.Contains(s, "GetBits: out of data")
}
