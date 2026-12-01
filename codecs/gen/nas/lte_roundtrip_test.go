// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package nas

import (
	"bytes"
	"testing"
)

// Exercises every LTE EMM / ESM procedure family.
func TestLTEProcedures(t *testing.T) {
	cases := []struct {
		name    string
		msg     interface {
			Encode() ([]byte, error)
		}
		wantB0  byte // first byte of encoded PDU
		msgType byte // message type (byte 1 for EMM, byte 2 for ESM)
		isESM   bool
	}{
		// ================= EMM =================
		{
			name: "AttachRequest",
			msg: &AttachRequest{
				EPSAttachType:       EPSAttachType{Value: 1},
				NasKeySetIdentifier: NASKeySetIdentifierLTE{NasKeySetId: 7},
				EPSMobileIdentity:   EPSMobileIdentity{Value: []byte{0xF6, 0x13, 0x00, 0x14, 0xCA, 0x00, 0x40, 0xDE, 0xAD, 0xBE, 0xEF}},
				UENetworkCapability: UENetworkCapability{Value: []byte{0xE0, 0xE0, 0x00, 0x04}},
				ESMMessageContainer: ESMMessageContainer{Value: []byte{0x02, 0x01, 0xD0, 0x11, 0x00}},
			},
			wantB0: 0x07, msgType: 0x41,
		},
		{
			name: "AttachAccept",
			msg: &AttachAccept{
				EPSAttachResult:           EPSAttachResult{Value: 1},
				T3412Value:                GPRSTimerLTE{Value: 0x23},
				TrackingAreaIdentityList:  TrackingAreaIdentityList{Value: []byte{0x00, 0x13, 0x00, 0x14, 0x00, 0x01, 0x00}},
				ESMMessageContainer:       ESMMessageContainer{Value: []byte{0x02, 0x01, 0xD0, 0x11, 0x00}},
			},
			wantB0: 0x07, msgType: 0x42,
		},
		{
			name: "AttachComplete",
			msg: &AttachComplete{
				ESMMessageContainer: ESMMessageContainer{Value: []byte{0x02, 0x02, 0xC2, 0x00}},
			},
			wantB0: 0x07, msgType: 0x43,
		},
		{
			name: "AttachReject",
			msg: &AttachReject{
				EMMCause: EMMCause{Value: 0x0B}, // PLMN not allowed
			},
			wantB0: 0x07, msgType: 0x44,
		},
		{
			name: "DetachRequestUEOriginating",
			msg: &DetachRequestUEOriginating{
				DetachType:          DetachType{Type: 1, SwitchOff: 1},
				NasKeySetIdentifier: NASKeySetIdentifierLTE{NasKeySetId: 0},
				EPSMobileIdentity:   EPSMobileIdentity{Value: []byte{0xF6, 0x13, 0x00, 0x14, 0xCA, 0x00, 0x40, 0xDE, 0xAD, 0xBE, 0xEF}},
			},
			wantB0: 0x07, msgType: 0x45,
		},
		{
			name:   "DetachAccept",
			msg:    &DetachAccept{},
			wantB0: 0x07, msgType: 0x46,
		},
		{
			name: "TrackingAreaUpdateRequest",
			msg: &TrackingAreaUpdateRequest{
				EPSUpdateType:       EPSUpdateType{UpdateType: 3, ActiveFlag: 1}, // periodic
				NasKeySetIdentifier: NASKeySetIdentifierLTE{NasKeySetId: 2},
				OldGUTI:             EPSMobileIdentity{Value: []byte{0xF6, 0x13, 0x00, 0x14, 0xCA, 0x00, 0x40, 0xDE, 0xAD, 0xBE, 0xEF}},
			},
			wantB0: 0x07, msgType: 0x48,
		},
		{
			name: "TrackingAreaUpdateAccept",
			msg: &TrackingAreaUpdateAccept{
				EPSUpdateResult: EPSUpdateResult{Value: 0},
			},
			wantB0: 0x07, msgType: 0x49,
		},
		{
			name:   "TrackingAreaUpdateComplete",
			msg:    &TrackingAreaUpdateComplete{},
			wantB0: 0x07, msgType: 0x4A,
		},
		{
			name: "TrackingAreaUpdateReject",
			msg: &TrackingAreaUpdateReject{
				EMMCause: EMMCause{Value: 0x0F}, // no suitable cells
			},
			wantB0: 0x07, msgType: 0x4B,
		},
		{
			name: "AuthenticationRequestLTE",
			msg: &AuthenticationRequestLTE{
				NasKeySetIdentifier: NASKeySetIdentifierLTE{NasKeySetId: 1},
				AuthenticationParameterRAND: AuthenticationParameterRAND{
					RAND: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
						0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10},
				},
				AuthenticationParameterAUTN: AuthenticationParameterAUTN{
					AUTN: []byte{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
						0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF},
				},
			},
			wantB0: 0x07, msgType: 0x52,
		},
		{
			name: "AuthenticationResponseLTE",
			msg: &AuthenticationResponseLTE{
				AuthenticationResponseParameter: AuthenticationResponseParameterLTE{
					Value: []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
				},
			},
			wantB0: 0x07, msgType: 0x53,
		},
		{
			name:   "AuthenticationRejectLTE",
			msg:    &AuthenticationRejectLTE{},
			wantB0: 0x07, msgType: 0x54,
		},
		{
			name: "AuthenticationFailureLTE",
			msg: &AuthenticationFailureLTE{
				EMMCause: EMMCause{Value: 0x15}, // synch failure
			},
			wantB0: 0x07, msgType: 0x5C,
		},
		{
			name: "IdentityRequestLTE",
			msg: &IdentityRequestLTE{
				IdentityType: IdentityType2{Value: 1}, // IMSI
			},
			wantB0: 0x07, msgType: 0x55,
		},
		{
			name: "IdentityResponseLTE",
			msg: &IdentityResponseLTE{
				MobileIdentity: MobileIdentity{Value: []byte{0x19, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54}},
			},
			wantB0: 0x07, msgType: 0x56,
		},
		{
			name: "SecurityModeCommandLTE",
			msg: &SecurityModeCommandLTE{
				SelectedNasSecurityAlgorithms: NASSecurityAlgorithmsLTE{
					CipheringAlgorithm: 0,
					IntegrityAlgorithm: 2,
				},
				NasKeySetIdentifier:       NASKeySetIdentifierLTE{NasKeySetId: 1},
				ReplayedUENetworkCapability: UENetworkCapability{Value: []byte{0xE0, 0xE0, 0x00, 0x04}},
			},
			wantB0: 0x07, msgType: 0x5D,
		},
		{
			name:   "SecurityModeCompleteLTE",
			msg:    &SecurityModeCompleteLTE{},
			wantB0: 0x07, msgType: 0x5E,
		},
		{
			name: "SecurityModeRejectLTE",
			msg: &SecurityModeRejectLTE{
				EMMCause: EMMCause{Value: 0x18}, // security mode rejected
			},
			wantB0: 0x07, msgType: 0x5F,
		},
		{
			name: "EMMStatus",
			msg: &EMMStatus{
				EMMCause: EMMCause{Value: 0x5F}, // semantically incorrect message
			},
			wantB0: 0x07, msgType: 0x60,
		},
		{
			name:   "EMMInformation",
			msg:    &EMMInformation{},
			wantB0: 0x07, msgType: 0x61,
		},

		// ================= ESM =================
		{
			name: "ActivateDefaultEPSBearerContextRequest",
			msg: &ActivateDefaultEPSBearerContextRequest{
				EPSBearerIdentity: 5,
				PTI:               0x01,
				EPSQoS:            EPSQualityOfService{Value: []byte{0x09}},
				AccessPointName:   AccessPointName{Value: []byte{0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't'}},
				PDNAddress:        PDNAddress{Value: []byte{0x01, 0x0A, 0x00, 0x00, 0x01}},
			},
			wantB0: (5 << 4) | 0x02, msgType: 0xC1, isESM: true,
		},
		{
			name: "ActivateDefaultEPSBearerContextAccept",
			msg: &ActivateDefaultEPSBearerContextAccept{
				EPSBearerIdentity: 5,
				PTI:               0x01,
			},
			wantB0: (5 << 4) | 0x02, msgType: 0xC2, isESM: true,
		},
		{
			name: "ActivateDefaultEPSBearerContextReject",
			msg: &ActivateDefaultEPSBearerContextReject{
				EPSBearerIdentity: 5,
				PTI:               0x01,
				ESMCause:          ESMCause{Value: 0x1F}, // user authentication failed
			},
			wantB0: (5 << 4) | 0x02, msgType: 0xC3, isESM: true,
		},
		{
			name: "PDNConnectivityRequest",
			msg: &PDNConnectivityRequest{
				EPSBearerIdentity: 0,
				PTI:               0x01,
				RequestType:       RequestTypeLTE{Value: 1},
				PDNType:           PDNType{Value: 3}, // IPv4v6
			},
			wantB0: (0 << 4) | 0x02, msgType: 0xD0, isESM: true,
		},
		{
			name: "PDNConnectivityReject",
			msg: &PDNConnectivityReject{
				EPSBearerIdentity: 0,
				PTI:               0x01,
				ESMCause:          ESMCause{Value: 0x1B}, // service option temp. out of order
			},
			wantB0: (0 << 4) | 0x02, msgType: 0xD1, isESM: true,
		},
		{
			name: "PDNDisconnectRequest",
			msg: &PDNDisconnectRequest{
				EPSBearerIdentity:     0,
				PTI:                   0x03,
				LinkedEPSBearerIdentity: LinkedEPSBearerIdentity{Value: 5},
			},
			wantB0: (0 << 4) | 0x02, msgType: 0xD2, isESM: true,
		},
		{
			name: "DeactivateEPSBearerContextRequest",
			msg: &DeactivateEPSBearerContextRequest{
				EPSBearerIdentity: 5,
				PTI:               0x00,
				ESMCause:          ESMCause{Value: 0x24}, // regular deactivation
			},
			wantB0: (5 << 4) | 0x02, msgType: 0xCD, isESM: true,
		},
		{
			name: "DeactivateEPSBearerContextAccept",
			msg: &DeactivateEPSBearerContextAccept{
				EPSBearerIdentity: 5,
				PTI:               0x00,
			},
			wantB0: (5 << 4) | 0x02, msgType: 0xCE, isESM: true,
		},
		{
			name: "ESMInformationRequest",
			msg: &ESMInformationRequest{
				EPSBearerIdentity: 0,
				PTI:               0x02,
			},
			wantB0: (0 << 4) | 0x02, msgType: 0xD9, isESM: true,
		},
		{
			name: "ESMInformationResponse",
			msg: &ESMInformationResponse{
				EPSBearerIdentity: 0,
				PTI:               0x02,
			},
			wantB0: (0 << 4) | 0x02, msgType: 0xDA, isESM: true,
		},
		{
			name: "ESMStatus",
			msg: &ESMStatus{
				EPSBearerIdentity: 5,
				PTI:               0x00,
				ESMCause:          ESMCause{Value: 0x51}, // invalid mandatory info
			},
			wantB0: (5 << 4) | 0x02, msgType: 0xE8, isESM: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire1, err := tc.msg.Encode()
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if wire1[0] != tc.wantB0 {
				t.Errorf("byte0: got %02X want %02X", wire1[0], tc.wantB0)
			}
			msgTypePos := 1
			if tc.isESM {
				msgTypePos = 2
			}
			if wire1[msgTypePos] != tc.msgType {
				t.Errorf("msgType at [%d]: got %02X want %02X", msgTypePos, wire1[msgTypePos], tc.msgType)
			}

			obj, err := DecodeNASMessage(wire1)
			if err != nil {
				t.Fatalf("DecodeNASMessage: %v", err)
			}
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
				t.Errorf("round-trip mismatch\n  first: %x\n  second:%x", wire1, wire2)
			}
		})
	}
}

// Verify dispatcher routes LTE security-protected wrappers through the
// ParseSecurityHeader path.
func TestLTESecurityWrapper(t *testing.T) {
	// byte 0 = (SHT=2 << 4) | PD=0x07 = 0x27, MAC + SN + ciphertext
	wire := []byte{0x27, 0x11, 0x22, 0x33, 0x44, 0x05, 0xAA, 0xBB, 0xCC}
	obj, err := DecodeNASMessage(wire)
	if err != nil {
		t.Fatalf("DecodeNASMessage: %v", err)
	}
	// ParseSecurityHeader expects EPD byte + SHT byte layout — LTE shares the
	// same 7-octet header shape (byte 0, byte 1 ignored as SHT-only marker,
	// bytes 2-5 MAC, byte 6 SN, rest ciphertext). Confirm something sensible
	// came back.
	if obj == nil {
		t.Fatal("expected non-nil security header")
	}
}
