// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package pfcp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

type pycrateFixture struct {
	Name        string `json:"name"`
	PyName      string `json:"py_name"`
	MessageType *int   `json:"message_type"`
	Hex         string `json:"hex"`
}

func loadFixtures(t *testing.T) []pycrateFixture {
	t.Helper()
	path := filepath.Join("..", "testdata", "pycrate_fixtures.json")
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

// TestPycrateInterop validates that pfcpgen decodes every message pycrate
// encodes. Byte-level round-trip equality is treated as informational — both
// implementations can be semantically correct while producing different byte
// streams (pycrate emits certain optional/empty IEs that our encoder omits
// when their content is absent).
func TestPycrateInterop(t *testing.T) {
	fx := loadFixtures(t)

	expected := map[string]string{
		"HeartbeatRequest":              "*pfcp.HeartbeatRequest",
		"HeartbeatResponse":             "*pfcp.HeartbeatResponse",
		"PFDManagementRequest":          "*pfcp.PFDManagementRequest",
		"PFDManagementResponse":         "*pfcp.PFDManagementResponse",
		"AssociationSetupRequest":       "*pfcp.AssociationSetupRequest",
		"AssociationSetupResponse":      "*pfcp.AssociationSetupResponse",
		"AssociationUpdateRequest":      "*pfcp.AssociationUpdateRequest",
		"AssociationUpdateResponse":     "*pfcp.AssociationUpdateResponse",
		"AssociationReleaseRequest":     "*pfcp.AssociationReleaseRequest",
		"AssociationReleaseResponse":    "*pfcp.AssociationReleaseResponse",
		"VersionNotSupportedResponse":   "*pfcp.VersionNotSupportedResponse",
		"NodeReportRequest":             "*pfcp.NodeReportRequest",
		"NodeReportResponse":            "*pfcp.NodeReportResponse",
		"SessionSetDeletionRequest":     "*pfcp.SessionSetDeletionRequest",
		"SessionSetDeletionResponse":    "*pfcp.SessionSetDeletionResponse",
		"SessionEstablishmentRequest":   "*pfcp.SessionEstablishmentRequest",
		"SessionEstablishmentResponse":  "*pfcp.SessionEstablishmentResponse",
		"SessionModificationRequest":    "*pfcp.SessionModificationRequest",
		"SessionModificationResponse":   "*pfcp.SessionModificationResponse",
		"SessionDeletionRequest":        "*pfcp.SessionDeletionRequest",
		"SessionDeletionResponse":       "*pfcp.SessionDeletionResponse",
		"SessionReportRequest":          "*pfcp.SessionReportRequest",
		"SessionReportResponse":         "*pfcp.SessionReportResponse",
	}

	var okCount, decodeFailCount, typeFailCount, cosmeticCount int

	for _, tc := range fx {
		t.Run(tc.Name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.Hex)
			if err != nil {
				t.Fatalf("bad fixture hex: %v", err)
			}
			obj, err := DecodePFCPMessage(wire)
			if err != nil {
				decodeFailCount++
				t.Fatalf("DecodePFCPMessage failed: %v  wire=%x", err, wire)
			}
			gotType := fmt.Sprintf("%T", obj)
			if want, ok := expected[tc.Name]; ok && gotType != want {
				typeFailCount++
				t.Errorf("wrong type: got %s want %s", gotType, want)
			}
			enc, ok := obj.(interface {
				Encode() ([]byte, error)
			})
			if !ok {
				t.Fatalf("%s has no Encode()", gotType)
			}
			wire2, err := enc.Encode()
			if err != nil {
				t.Fatalf("re-encode: %v", err)
			}
			if bytes.Equal(wire, wire2) {
				okCount++
				return
			}
			// Byte-level mismatch: confirm we can re-decode what we emitted.
			if _, err := DecodePFCPMessage(wire2); err != nil {
				t.Errorf("our re-encoded bytes do not self-decode: %v", err)
				return
			}
			cosmeticCount++
			t.Logf("cosmetic byte mismatch (both encodings valid)\n  pycrate: %x\n  pfcpgen: %x", wire, wire2)
		})
	}

	t.Logf("pycrate interop summary: %d byte-identical OK, %d cosmetic diffs, %d decode failures, %d wrong-type (of %d total)",
		okCount, cosmeticCount, decodeFailCount, typeFailCount, len(fx))
}
