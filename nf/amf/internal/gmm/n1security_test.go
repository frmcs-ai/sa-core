// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"bytes"
	"context"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
)

func TestEncodeDLNASTransportN1SMCausePreservesPayloadSessionAndCause(t *testing.T) {
	gsm := []byte{0x2e, 0x05, 0x07, nas.MessageTypePDUSessionEstablishmentRequest, 0xff, 0xff}
	raw, err := EncodeDLNASTransportN1SMCause(gsm, 5, Cause5GMMDNNNotSupportedOrSubscribed)
	if err != nil {
		t.Fatalf("EncodeDLNASTransportN1SMCause: %v", err)
	}
	if len(raw) < 3 || raw[0] != 0x7e || raw[2] != nas.MessageTypeDLNASTransport {
		t.Fatalf("DL NAS TRANSPORT header=%x", raw)
	}
	var dl nas.DLNASTransport
	if err := dl.Decode(raw[3:]); err != nil {
		t.Fatalf("decode DL NAS TRANSPORT: %v", err)
	}
	if !bytes.Equal(dl.PayloadContainer.Value, gsm) || dl.PDUSessionID == nil || dl.PDUSessionID.Value != 5 {
		t.Fatalf("payload/session=%x/%v", dl.PayloadContainer.Value, dl.PDUSessionID)
	}
	if dl.Cause5GMM == nil || dl.Cause5GMM.Value != Cause5GMMDNNNotSupportedOrSubscribed {
		t.Fatalf("cause=%v, want %d", dl.Cause5GMM, Cause5GMMDNNNotSupportedOrSubscribed)
	}
}

func TestDispatchSecureN1SMProtectsAndAtomicallyAdvancesDLCount(t *testing.T) {
	r := newRig(t)
	u := securedRegisteredUE(t)
	r.seedUE(t, u)
	gsm := []byte{0x2e, 0x0a, 0x01, 0xc2}

	plain, err := EncodeDLNASTransportN1SM(gsm, 10)
	if err != nil {
		t.Fatalf("EncodeDLNASTransportN1SM: %v", err)
	}
	expected, err := WrapDownlinkSecure(securityCtxFromUE(u), SHTIntegrityCiphered, plain)
	if err != nil {
		t.Fatalf("WrapDownlinkSecure: %v", err)
	}
	wire, err := r.d.DispatchSecureN1SM(context.Background(), u.AMFUENGAPID, 10, gsm)
	if err != nil {
		t.Fatalf("DispatchSecureN1SM: %v", err)
	}
	if !bytes.Equal(wire, expected) {
		t.Fatalf("protected N1 wire=%x want=%x", wire, expected)
	}
	if got := r.loadUE(t, u.AMFUENGAPID).DLCount; got != u.DLCount+1 {
		t.Fatalf("DLCount=%d want=%d", got, u.DLCount+1)
	}

	second, err := r.d.DispatchSecureN1SM(context.Background(), u.AMFUENGAPID, 10, gsm)
	if err != nil {
		t.Fatalf("second DispatchSecureN1SM: %v", err)
	}
	if bytes.Equal(second, wire) || second[6] != byte(u.DLCount+1) {
		t.Fatalf("second downlink reused NAS COUNT: first=%x second=%x", wire, second)
	}
	if got := r.loadUE(t, u.AMFUENGAPID).DLCount; got != u.DLCount+2 {
		t.Fatalf("second DLCount=%d want=%d", got, u.DLCount+2)
	}
}
