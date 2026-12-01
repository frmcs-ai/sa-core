// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// uemodify_test.go — dispatcher-level tests for the AMF relaying an
// uplink 5GSM message (N1 SM container) that belongs to an existing PDU
// session to the SMF's Update SM Context (TS 24.501 §5.4.5.2, TS 23.502
// §4.3.3.2). The UE-requested PDU SESSION MODIFICATION REQUEST (NAS
// message type 201, TS 24.501 §6.4.2) travels this path; the AMF is a
// transparent relay and does not parse the 5GSM payload.
package gmm

import (
	"bytes"
	"context"
	"errors"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
)

// ulNASTransportWith wraps a 5GSM message in a UL NAS Transport
// (TS 24.501 §8.2.10) carrying an N1 SM container for the given PDU
// session ID, then secures it as an uplink NAS PDU under sec.
func ulNASTransportWith(t *testing.T, sec *SecurityContext, psi uint8, n1 []byte) []byte {
	t.Helper()
	ul := &nas.ULNASTransport{
		PayloadContainerType: nas.PayloadContainerType{Type: nas.PayloadContainerTypeN1SmInformation},
		PayloadContainer:     nas.PayloadContainer{Value: n1},
		PDUSessionID:         &nas.FiveGMMCause{Value: psi},
	}
	plain, err := ul.Encode()
	if err != nil {
		t.Fatalf("encode UL NAS Transport: %v", err)
	}
	return wrapUplinkForTest(t, sec, SHTIntegrityCiphered, plain)
}

// modificationRequestN1 builds a UE-requested PDU SESSION MODIFICATION
// REQUEST (TS 24.501 §8.3.7) 5GSM message for the given PDU session ID
// and PTI.
func modificationRequestN1(t *testing.T, psi, pti uint8) []byte {
	t.Helper()
	req := &nas.PDUSessionModificationRequest{PDUSessionID: psi, PTI: pti}
	raw, err := req.Encode()
	if err != nil {
		t.Fatalf("encode MODIFICATION REQUEST: %v", err)
	}
	return raw
}

// TestUplink5GSM_ModificationRequest_RelayedToSMF — a REGISTERED UE's
// UL NAS Transport carrying a PDU SESSION MODIFICATION REQUEST (type
// 201) for an existing PDU session is relayed to the SMF's Update SM
// Context (n1SmMsg), keyed by the stored smContextRef. The AMF forwards
// the raw N1 verbatim (transparent relay) and does not create a new SM
// context.
func TestUplink5GSM_ModificationRequest_RelayedToSMF(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()

	const psi = uint8(5)
	const pti = uint8(7)
	u := securedRegisteredUE(t)
	u.PDUSessions = []PDUSessionRef{{PDUSessionID: int(psi), SmContextRef: "smref-5", DNN: "internet"}}
	r.seedUE(t, u)

	n1 := modificationRequestN1(t, psi, pti)
	sec := securityCtxFromUE(u)
	pdu := ulNASTransportWith(t, sec, psi, n1)

	out, err := r.d.DispatchSecuredUplink(ctx, u.AMFUENGAPID, u.RANUENGAPID, pdu)
	if err != nil {
		t.Fatalf("DispatchSecuredUplink: %v", err)
	}
	// No synchronous NAS downlink — the SMF's MODIFICATION COMMAND (if
	// it accepts) comes back asynchronously via Namf_Communication.
	if out.Kind != OutcomeNone {
		t.Fatalf("outcome kind = %v, want OutcomeNone", out.Kind)
	}

	// The raw N1 was relayed to the SMF Update SM Context for the
	// stored ref, byte-for-byte (transparent relay).
	if len(r.nsmf.n1) != 1 {
		t.Fatalf("SMF UpdateSMContextN1 calls = %d, want 1", len(r.nsmf.n1))
	}
	if r.nsmf.n1[0].ref != "smref-5" {
		t.Fatalf("relayed to ref %q, want smref-5", r.nsmf.n1[0].ref)
	}
	if !bytes.Equal(r.nsmf.n1[0].n1, n1) {
		t.Fatalf("relayed N1 differs from the UE's MODIFICATION REQUEST\n got %x\nwant %x", r.nsmf.n1[0].n1, n1)
	}
	if r.nsmf.n1[0].n1[3] != nas.MessageTypePDUSessionModificationRequest {
		t.Fatalf("relayed 5GSM type %#x, want MODIFICATION REQUEST (201)", r.nsmf.n1[0].n1[3])
	}

	// The uplink NAS COUNT advanced (integrity-checked uplink).
	if got := r.loadUE(t, u.AMFUENGAPID).ULCount; got != u.ULCount+1 {
		t.Fatalf("ULCount = %d, want %d", got, u.ULCount+1)
	}
}

// TestUplink5GSM_UnknownSession_Errors — an uplink 5GSM message for a
// PDU session the UE has no context for is an error (no ref to key the
// relay), not a silent drop.
func TestUplink5GSM_UnknownSession_Errors(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()

	u := securedRegisteredUE(t) // no PDUSessions
	r.seedUE(t, u)

	n1 := modificationRequestN1(t, 9, 7)
	sec := securityCtxFromUE(u)
	pdu := ulNASTransportWith(t, sec, 9, n1)

	if _, err := r.d.DispatchSecuredUplink(ctx, u.AMFUENGAPID, u.RANUENGAPID, pdu); err == nil {
		t.Fatal("uplink 5GSM for unknown session accepted; want error")
	}
	if len(r.nsmf.n1) != 0 {
		t.Fatalf("relayed %d N1 for an unknown session", len(r.nsmf.n1))
	}
}

// TestUplink5GSM_RelayError_Propagates — an SMF Update SM Context
// failure surfaces to the caller (so the NGAP layer can log/retry),
// rather than being swallowed.
func TestUplink5GSM_RelayError_Propagates(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()

	const psi = uint8(5)
	u := securedRegisteredUE(t)
	u.PDUSessions = []PDUSessionRef{{PDUSessionID: int(psi), SmContextRef: "smref-5"}}
	r.seedUE(t, u)
	r.nsmf.n1Err = errors.New("smf down")

	n1 := modificationRequestN1(t, psi, 7)
	sec := securityCtxFromUE(u)
	pdu := ulNASTransportWith(t, sec, psi, n1)

	if _, err := r.d.DispatchSecuredUplink(ctx, u.AMFUENGAPID, u.RANUENGAPID, pdu); err == nil {
		t.Fatal("relay error swallowed; want propagation")
	}
}
