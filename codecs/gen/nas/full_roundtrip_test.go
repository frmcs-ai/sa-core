// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package nas

import (
	"bytes"
	"testing"

	"github.com/makemytechnology/nasgen/pkg/runtime"
)

// Covers one representative message from each 5GMM / 5GSM procedure family.
// Each case encodes a populated struct, decodes via the dispatcher, and
// re-encodes to confirm byte-level stability.

func TestAllProcedures(t *testing.T) {
	cases := []struct {
		name string
		msg  interface {
			Encode() ([]byte, error)
		}
		wantEPD     byte
		wantMsgType byte
	}{
		{
			name: "AuthenticationRequest",
			msg: &AuthenticationRequest{
				NgKSI: NASKeySetIdentifier{KeySetIdentifier: 1},
				Spare: NASKeySetIdentifier{},
				ABBA:  ABBA{Value: []byte{0x00, 0x00}},
			},
			wantEPD: 0x7E, wantMsgType: 0x56,
		},
		{
			name: "AuthenticationResponse",
			msg:  &AuthenticationResponse{},
			wantEPD: 0x7E, wantMsgType: 0x57,
		},
		{
			name: "AuthenticationReject",
			msg:  &AuthenticationReject{},
			wantEPD: 0x7E, wantMsgType: 0x58,
		},
		{
			name: "AuthenticationFailure",
			msg: &AuthenticationFailure{
				Cause5GMM: FiveGMMCause{Value: 0x15}, // synch failure
			},
			wantEPD: 0x7E, wantMsgType: 0x59,
		},
		{
			name: "IdentityRequest",
			msg: &IdentityRequest{
				IdentityType: ServiceType{Value: 1}, // SUCI
			},
			wantEPD: 0x7E, wantMsgType: 0x5B,
		},
		{
			name: "IdentityResponse",
			msg: &IdentityResponse{
				MobileIdentity5GS: &runtime.NoIdentity{},
			},
			wantEPD: 0x7E, wantMsgType: 0x5C,
		},
		{
			name: "SecurityModeCommand",
			msg: &SecurityModeCommand{
				SelectedNASSecurityAlgorithms: NASSecurityAlgorithms{
					CipheringAlgorithm: 0, // NIA0/NEA0
					IntegrityAlgorithm: 1, // 128-NIA1
				},
				NgKSI: NASKeySetIdentifier{KeySetIdentifier: 0},
				ReplayedUESecurityCapabilities: ReplayedUESecurityCapabilities{
					Value: []byte{0x80, 0x80}, // NEA0/NIA0 only
				},
			},
			wantEPD: 0x7E, wantMsgType: 0x5D,
		},
		{
			name: "SecurityModeComplete",
			msg:  &SecurityModeComplete{},
			wantEPD: 0x7E, wantMsgType: 0x5E,
		},
		{
			name: "SecurityModeReject",
			msg:  &SecurityModeReject{Cause5GMM: FiveGMMCause{Value: 0x17}},
			wantEPD: 0x7E, wantMsgType: 0x5F,
		},
		{
			name: "ServiceRequest",
			msg: &ServiceRequest{
				NgKSI:       NASKeySetIdentifier{KeySetIdentifier: 2},
				ServiceType: ServiceType{Value: 1}, // data
				STMSI5G:     &runtime.STMSI5G{AmfSetId: 0x100, AmfPointer: 0x05, TMSI5G: 0xABCDEF01},
			},
			wantEPD: 0x7E, wantMsgType: 0x4C,
		},
		{
			name: "ServiceAccept",
			msg:  &ServiceAccept{},
			wantEPD: 0x7E, wantMsgType: 0x4E,
		},
		{
			name: "ServiceReject",
			msg:  &ServiceReject{Cause5GMM: FiveGMMCause{Value: 0x09}},
			wantEPD: 0x7E, wantMsgType: 0x4D,
		},
		{
			name: "FivegmmStatus",
			msg:  &FivegmmStatus{Cause5GMM: FiveGMMCause{Value: 0x60}},
			wantEPD: 0x7E, wantMsgType: 0x64,
		},
		{
			name: "DeregistrationRequestUEOriginating",
			msg: &DeregistrationRequestUEOriginating{
				NgKSI:             NASKeySetIdentifier{KeySetIdentifier: 7},
				DeregistrationType: RegistrationType5GS{RegistrationType: 1},
				MobileIdentity5GS: &runtime.NoIdentity{},
			},
			wantEPD: 0x7E, wantMsgType: 0x45,
		},
		{
			name: "ULNASTransport",
			msg: &ULNASTransport{
				PayloadContainerType: PayloadContainerType{Type: 1}, // N1 SM
				PayloadContainer:     PayloadContainer{Value: []byte{0xDE, 0xAD}},
			},
			wantEPD: 0x7E, wantMsgType: 0x67,
		},
		{
			name: "DLNASTransport",
			msg: &DLNASTransport{
				PayloadContainerType: PayloadContainerType{Type: 1},
				PayloadContainer:     PayloadContainer{Value: []byte{0xBE, 0xEF}},
			},
			wantEPD: 0x7E, wantMsgType: 0x68,
		},
		{
			name: "PDUSessionEstablishmentRequest",
			msg: &PDUSessionEstablishmentRequest{
				PDUSessionID: 5,
				PTI:          0x01,
				IntegrityProtectionMaximumDataRate: MaxDataRatePerUEForUserPlaneIntegrity{
					MaxUL: 0xFF, MaxDL: 0xFF,
				},
			},
			wantEPD: 0x2E, wantMsgType: 0xC1,
		},
		{
			name: "PDUSessionEstablishmentAccept",
			msg: &PDUSessionEstablishmentAccept{
				PDUSessionID: 5,
				PTI:          0x01,
				SelectedPDUSessionType: PDUSessionType{Value: 1}, // IPv4
				SelectedSSCMode:        SSCMode{Value: 1},
				AuthorizedQoSRules:     AuthorizedQoSRules{Value: []byte{0x01, 0x00, 0x06, 0x20, 0x41, 0x01, 0x01, 0x01}},
				SessionAMBR:            SessionAMBR{UnitUL: 6, SessionAMBRUL: 1000, UnitDL: 6, SessionAMBRDL: 5000},
			},
			wantEPD: 0x2E, wantMsgType: 0xC2,
		},
		{
			name: "PDUSessionEstablishmentReject",
			msg: &PDUSessionEstablishmentReject{
				PDUSessionID: 5,
				PTI:          0x01,
				Cause5GSM:    FiveGSMCause{Value: 0x1B}, // service option temporarily out of order
			},
			wantEPD: 0x2E, wantMsgType: 0xC3,
		},
		{
			name: "PDUSessionReleaseCommand",
			msg: &PDUSessionReleaseCommand{
				PDUSessionID: 5,
				PTI:          0x02,
				Cause5GSM:    FiveGSMCause{Value: 0x24}, // regular deactivation
			},
			wantEPD: 0x2E, wantMsgType: 0xD3,
		},
		{
			name: "PDUSessionReleaseComplete",
			msg: &PDUSessionReleaseComplete{
				PDUSessionID: 5,
				PTI:          0x03,
			},
			wantEPD: 0x2E, wantMsgType: 0xD4,
		},
		{
			name: "FivegsmStatus",
			msg: &FivegsmStatus{
				PDUSessionID: 5,
				PTI:          0x00,
				Cause5GSM:    FiveGSMCause{Value: 0x51}, // semantic error
			},
			wantEPD: 0x2E, wantMsgType: 0xD6,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire1, err := tc.msg.Encode()
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if wire1[0] != tc.wantEPD {
				t.Errorf("EPD: got %02X want %02X", wire1[0], tc.wantEPD)
			}
			// For 5GMM msg type is byte 2; for 5GSM it's byte 3.
			msgTypePos := 2
			if tc.wantEPD == 0x2E {
				msgTypePos = 3
			}
			if wire1[msgTypePos] != tc.wantMsgType {
				t.Errorf("MsgType: got %02X want %02X", wire1[msgTypePos], tc.wantMsgType)
			}

			obj, err := DecodeNASMessage(wire1)
			if err != nil {
				t.Fatalf("DecodeNASMessage: %v", err)
			}
			// Re-encode
			enc2, ok := obj.(interface {
				Encode() ([]byte, error)
			})
			if !ok {
				t.Fatalf("decoded type %T lacks Encode", obj)
			}
			wire2, err := enc2.Encode()
			if err != nil {
				t.Fatalf("re-Encode: %v", err)
			}
			if !bytes.Equal(wire1, wire2) {
				t.Errorf("round-trip byte mismatch\n  first: %x\n  second:%x", wire1, wire2)
			}
		})
	}
}

// Verify the dispatcher surfaces security-protected 5GMM wrappers.
func TestDispatcherSecurityHeader(t *testing.T) {
	// EPD=0x7E, SHT=2 (integrity-protected & ciphered), MAC 0xAA..AD, SN=1, ciphertext
	wire := []byte{0x7E, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0xDE, 0xAD, 0xBE, 0xEF}
	obj, err := DecodeNASMessage(wire)
	if err != nil {
		t.Fatalf("DecodeNASMessage: %v", err)
	}
	h, ok := obj.(*runtime.NASSecurityHeader)
	if !ok {
		t.Fatalf("expected *NASSecurityHeader, got %T", obj)
	}
	if h.SequenceNumber != 1 || h.MAC != [4]byte{0xAA, 0xBB, 0xCC, 0xDD} {
		t.Errorf("bad header: %+v", h)
	}
	if !bytes.Equal(h.PlainNASMessage, []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Errorf("bad ciphertext: %x", h.PlainNASMessage)
	}
}
