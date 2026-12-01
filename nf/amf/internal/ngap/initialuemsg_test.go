// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// initialuemsg_test.go — wire pins for the InitialUEMessage NAS
// dispatch: the Requested NSSAI IE extraction from a plain
// REGISTRATION REQUEST (TS 24.501 §9.11.3.37) and the recognition of
// an integrity-protected SERVICE REQUEST from a CM-IDLE UE
// (TS 24.501 §5.6.1, §4.4.6). The registration path must stay
// byte-identical when the new IEs/messages are absent — asserted by
// pinning the legacy parse outputs on the legacy input.
package ngap

import (
	"testing"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	nasruntime "github.com/makemytechnology/nasgen/pkg/runtime"
)

// legacySUCIRegistrationRequest builds the same plain REGISTRATION
// REQUEST shape the app-level tests drive (initial registration,
// NULL-scheme SUCI), optionally appending a Requested NSSAI IE.
func legacySUCIRegistrationRequest(t *testing.T, requestedNSSAI []byte) []byte {
	t.Helper()
	suci := []byte{0x01, 0x02, 0xF8, 0x39, 0xF0, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	rr := &gennas.RegistrationRequest{}
	rr.RegistrationType5GS.Decode(0x1) // initial registration
	rr.NgKSI.Decode(0x7)
	mi, err := nasruntime.DecodeMobileIdentity5GS(suci)
	if err != nil {
		t.Fatalf("decode SUCI mobile identity: %v", err)
	}
	rr.MobileIdentity5GS = mi
	rr.UESecurityCapability = &gennas.UESecurityCapability{Value: []byte{0xE0, 0x60}}
	if requestedNSSAI != nil {
		rr.RequestedNSSAI = &gennas.NSSAI{Value: requestedNSSAI}
	}
	out, err := rr.Encode()
	if err != nil {
		t.Fatalf("encode RegistrationRequest: %v", err)
	}
	return out
}

// TestParseInitialRegistrationRequest_RequestedNSSAI — the IE 0x2F
// (TLV) decodes into the S-NSSAI list handed to the gmm layer; absent
// IE ⇒ nil (legacy behaviour, TS 24.501 §5.5.1.2.2).
func TestParseInitialRegistrationRequest_RequestedNSSAI(t *testing.T) {
	// Two S-NSSAIs: {SST=1} and {SST=2, SD=0a0b0c} (§9.11.2.8).
	withIE := legacySUCIRegistrationRequest(t, []byte{0x01, 0x01, 0x04, 0x02, 0x0a, 0x0b, 0x0c})
	regType, _, miKind, _, nssai, ueSecCap, ok, parseErr := parseInitialRegistrationRequest(withIE)
	if !ok {
		t.Fatalf("Registration Request not recognised: %v", parseErr)
	}
	if regType != 1 || miKind != "SUCI" {
		t.Fatalf("legacy fields changed: regType=%d miKind=%s", regType, miKind)
	}
	if len(nssai) != 2 || nssai[0].SST != 1 || nssai[1].SST != 2 || nssai[1].SD != "0a0b0c" {
		t.Fatalf("requested NSSAI = %+v", nssai)
	}
	if len(ueSecCap) != 2 || ueSecCap[0] != 0xE0 || ueSecCap[1] != 0x60 {
		t.Fatalf("UE security capability = % x", ueSecCap)
	}

	// Absent IE — legacy parse outputs unchanged, nssai nil.
	without := legacySUCIRegistrationRequest(t, nil)
	regType2, _, miKind2, miHex2, nssai2, _, ok, parseErr := parseInitialRegistrationRequest(without)
	if !ok || nssai2 != nil {
		t.Fatalf("absent-IE parse: ok=%v nssai=%+v err=%v", ok, nssai2, parseErr)
	}
	if regType2 != regType || miKind2 != miKind || miHex2 == "" {
		t.Fatalf("legacy outputs changed on the no-IE path")
	}
}

// TestPeekInitialServiceRequest_WirePin — an SHT=1 secured envelope
// wrapping a SERVICE REQUEST yields the 4-byte 5G-TMSI (hex) from the
// 5G-S-TMSI cleartext IE (TS 24.501 §4.4.6 / §9.11.3.4 type 4).
func TestPeekInitialServiceRequest_WirePin(t *testing.T) {
	inner := []byte{
		0x7E, 0x00, 0x4C, // plain header, MT=76 Service Request
		0x11,       // ngKSI=1, service type=1
		0x00, 0x07, // LV-E length of 5G-S-TMSI
		0xF4, 0x00, 0x40, // type=4, AMF Set ID 1 / pointer 0
		0xDE, 0xAD, 0xBE, 0xEF, // 5G-TMSI
	}
	pdu := []byte{0x7E, 0x01, 0x99, 0x99, 0x99, 0x99, 0x03} // EPD, SHT=1, MAC, SQN
	pdu = append(pdu, inner...)

	tmsi, ok := peekInitialServiceRequest(pdu)
	if !ok {
		t.Fatalf("Service Request not recognised")
	}
	if tmsi != "deadbeef" {
		t.Fatalf("tmsi = %q, want deadbeef", tmsi)
	}
}

// TestPeekInitialServiceRequest_Negatives — plain PDUs, ciphered
// envelopes (unpeekable) and non-Service-Request inners are refused.
func TestPeekInitialServiceRequest_Negatives(t *testing.T) {
	plainRR := legacySUCIRegistrationRequest(t, nil)
	if _, ok := peekInitialServiceRequest(plainRR); ok {
		t.Fatalf("plain Registration Request misread as Service Request")
	}
	ciphered := []byte{0x7E, 0x02, 0, 0, 0, 0, 0, 0x7E, 0x00, 0x4C}
	if _, ok := peekInitialServiceRequest(ciphered); ok {
		t.Fatalf("SHT=2 envelope accepted — the inner is not peekable")
	}
	regInside := append([]byte{0x7E, 0x01, 0, 0, 0, 0, 0}, plainRR...)
	if _, ok := peekInitialServiceRequest(regInside); ok {
		t.Fatalf("secured Registration Request misread as Service Request")
	}
}

// TestAuthenticationFailure_DecodeWirePin — the plain AUTHENTICATION
// FAILURE (TS 24.501 §8.2.4) the UplinkNASTransport handler routes:
// 5GMM cause #21 + the 14-byte AUTS in the Authentication failure
// parameter IE (IEI 0x30).
func TestAuthenticationFailure_DecodeWirePin(t *testing.T) {
	pdu := []byte{0x7E, 0x00, 0x59, 0x15, 0x30, 0x0E}
	auts := make([]byte, 14)
	for i := range auts {
		auts[i] = byte(0xC0 + i)
	}
	pdu = append(pdu, auts...)

	msg, err := gennas.DecodeNASMessage(pdu)
	if err != nil {
		t.Fatalf("DecodeNASMessage: %v", err)
	}
	af, ok := msg.(*gennas.AuthenticationFailure)
	if !ok {
		t.Fatalf("decoded %T, want *AuthenticationFailure", msg)
	}
	if af.Cause5GMM.Value != 21 {
		t.Fatalf("cause = %d, want 21 (synch failure)", af.Cause5GMM.Value)
	}
	if af.AuthenticationFailureParameter == nil || len(af.AuthenticationFailureParameter.AUTS) != 14 {
		t.Fatalf("AUTS missing/short: %+v", af.AuthenticationFailureParameter)
	}
	for i, b := range af.AuthenticationFailureParameter.AUTS {
		if b != byte(0xC0+i) {
			t.Fatalf("AUTS[%d] = %#x", i, b)
		}
	}
}

// TestParseInitialRegistrationRequest_SecuredWirePin pins the exact
// NAS-PDU that stalled 3 of 20 rfsim registrations: a UE that already
// holds a 5G-GUTI retries its REGISTRATION REQUEST integrity protected
// (TS 24.501 §4.4.4.2), and the AMF used to read only the outer header,
// fail to recognise a Registration Request and DROP the message. The UE
// then retransmits into silence until T3510. TS 24.501 §4.4.4.3
// requires the AMF to process it — unauthenticated if it cannot verify
// the MAC — and authenticate before accepting.
//
// Captured on the O-RAN gNB rig, 2026-08-22.
func TestParseInitialRegistrationRequest_SecuredWirePin(t *testing.T) {
	pdu := []byte{
		0x7e, 0x01, 0x6a, 0xd7, 0x81, 0x95, 0x02, // EPD, SHT=1, MAC, SQN
		0x7e, 0x00, 0x41, 0x19, // inner plain REGISTRATION REQUEST
		0x00, 0x0d, 0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x00,
		0x21, 0x43, 0x65, 0x00, 0x60, 0x2e, 0x08, 0xe0, 0x60,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	_, _, miKind, _, _, ueSecCap, ok, parseErr := parseInitialRegistrationRequest(pdu)
	if !ok {
		t.Fatalf("secured Registration Request not recognised — the AMF would drop it: %v", parseErr)
	}
	if miKind == "" {
		t.Fatalf("no mobile identity decoded from the inner message")
	}
	if len(ueSecCap) != 8 || ueSecCap[0] != 0xe0 || ueSecCap[1] != 0x60 {
		t.Fatalf("captured UE security capability = % x", ueSecCap)
	}
	// A ciphered envelope stays unreadable: nothing to parse before key
	// selection, so it must not be mistaken for a plain message.
	ciphered := append([]byte{0x7e, 0x02, 0, 0, 0, 0, 0}, pdu[7:]...)
	if _, _, _, _, _, _, ok, _ := parseInitialRegistrationRequest(ciphered); ok {
		t.Fatalf("SHT=2 envelope parsed — the inner is ciphered")
	}
}

// TestParseInitialRegistrationRequest_ProtocolErrorCause pins the local
// TS 24.501 §5.5.1.2.8(b) / §7.5.1 decision that motivated this path:
// a Registration Request whose mandatory Mobile identity LV-E is empty
// is still recognizable as Registration Request and maps to cause #96,
// while an optional-IE codec failure uses the permitted generic #111.
func TestParseInitialRegistrationRequest_ProtocolErrorCause(t *testing.T) {
	valid := legacySUCIRegistrationRequest(t, nil)
	if len(valid) < 6 {
		t.Fatalf("codec produced unexpectedly short Registration Request: %d", len(valid))
	}

	missingMobileID := append([]byte(nil), valid[:6]...)
	missingMobileID[4], missingMobileID[5] = 0, 0 // mandatory Mobile identity LV-E length
	_, _, _, _, _, _, ok, err := parseInitialRegistrationRequest(missingMobileID)
	if ok || err == nil {
		t.Fatalf("missing mandatory Mobile identity: ok=%v err=%v", ok, err)
	}
	if cause := registrationRequestProtocolErrorCause(err); cause != gmm.RejectCauseInvalidMandatoryInformation {
		t.Fatalf("missing mandatory Mobile identity cause=%d, want %d", cause, gmm.RejectCauseInvalidMandatoryInformation)
	}

	malformedOptional := append(append([]byte(nil), valid...), 0x2E, 0x02, 0xE0)
	_, _, _, _, _, _, ok, err = parseInitialRegistrationRequest(malformedOptional)
	if ok || err == nil {
		t.Fatalf("malformed optional IE: ok=%v err=%v", ok, err)
	}
	if cause := registrationRequestProtocolErrorCause(err); cause != gmm.RejectCauseProtocolErrorUnspecified {
		t.Fatalf("malformed optional IE cause=%d, want %d", cause, gmm.RejectCauseProtocolErrorUnspecified)
	}
}
