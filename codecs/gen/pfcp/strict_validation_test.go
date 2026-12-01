package pfcp

import (
	"bytes"
	"errors"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
	"net"
	"testing"
)

func TestStrictPresenceFirstWinsAndVendorIsolation(t *testing.T) {
	// Independent TLV bytes: Recovery Time Stamp is mandatory in Heartbeat.
	var heartbeat HeartbeatRequest
	if err := heartbeat.Decode(nil); !errors.Is(err, runtime.ErrMandatoryIEMissing) {
		t.Fatalf("missing timestamp: %v", err)
	}
	first := []byte{0, 96, 0, 4, 0, 0, 0, 1}
	second := []byte{0, 96, 0, 4, 0, 0, 0, 2}
	if err := heartbeat.Decode(append(first, second...)); err != nil {
		t.Fatal(err)
	}
	if heartbeat.RecoveryTimeStamp.Value != 1 {
		t.Fatal("duplicate replaced first IE")
	}
	vendor := []byte{0x80, 96, 0, 6, 0, 1, 0, 0, 0, 3}
	if err := heartbeat.Decode(vendor); !errors.Is(err, runtime.ErrMandatoryIEMissing) {
		t.Fatalf("vendor aliased standard: %v", err)
	}
	// Failed decode must leave previous successful state untouched.
	if heartbeat.RecoveryTimeStamp.Value != 1 {
		t.Fatal("failed decode mutated destination")
	}
}

func TestStrictEstablishmentResponseConditionalAndRejection(t *testing.T) {
	node := []byte{0, 60, 0, 5, 0, 10, 0, 0, 1}
	cause := []byte{0, 19, 0, 1, 1}
	var response SessionEstablishmentResponse
	if err := response.Decode(append(node, cause...)); !errors.Is(err, runtime.ErrConditionalIEMissing) {
		t.Fatalf("missing accepted UPFSEID: %v", err)
	}
	if err := response.Decode([]byte{0, 19, 0, 1, 64}); err != nil {
		t.Fatalf("valid cause-only rejection: %v", err)
	}
	if _, err := (&SessionEstablishmentResponse{Cause: Cause{Value: 64}}).Encode(); err != nil {
		t.Fatalf("encode rejection: %v", err)
	}
}

func TestStrictNestedPresenceAndEncoderBounds(t *testing.T) {
	var create CreatePDR
	if err := create.DecodeBytes([]byte{0, 56, 0, 2, 0, 1}); !errors.Is(err, runtime.ErrMandatoryIEMissing) {
		t.Fatalf("missing grouped Precedence/PDI: %v", err)
	}
	request := AssociationSetupRequest{NodeID: runtime.NodeID{Type: 0, IPv4: net.ParseIP("10.0.0.1")}, RecoveryTimeStamp: RecoveryTimeStamp{Value: 1}}
	request.SequenceNumber = 1 << 24
	if _, err := request.Encode(); err == nil {
		t.Fatal("sequence silently truncated")
	}
	request.SequenceNumber = 1
	request.NodeID.IPv4 = net.ParseIP("2001:db8::1")
	if _, err := request.Encode(); err == nil {
		t.Fatal("wrong address family encoded")
	}
	if _, err := (&APNDNN{Value: string(bytes.Repeat([]byte{'a'}, 64))}).EncodeChecked(); err == nil {
		t.Fatal("oversized label encoded")
	}
	if _, err := (&MBR{UL: 1 << 40}).EncodeChecked(); err == nil {
		t.Fatal("40-bit rate silently saturated")
	}
	if _, err := (&ApplicationID{Value: bytes.Repeat([]byte{1}, 65536)}).EncodeBytesChecked(); err == nil {
		t.Fatal("oversized IE encoded")
	}
}

func TestStrictHeaderAndBundleFraming(t *testing.T) {
	original, err := (&HeartbeatRequest{SequenceNumber: 1, RecoveryTimeStamp: RecoveryTimeStamp{Value: 1}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(original); n++ {
		if _, err := DecodePFCPMessage(original[:n]); err == nil {
			t.Fatalf("accepted truncation %d", n)
		}
	}
	if _, err := DecodePFCPMessage(append(append([]byte{}, original...), 0)); err == nil {
		t.Fatal("accepted unexplained trailing octet")
	}
	bundled := append(append([]byte{}, original...), original...)
	bundled[0] |= 4
	before := append([]byte{}, bundled...)
	messages, err := DecodePFCPDatagram(bundled)
	if err != nil || len(messages) != 2 {
		t.Fatalf("bundle: %v %d", err, len(messages))
	}
	if !bytes.Equal(before, bundled) {
		t.Fatal("decoder mutated wire input")
	}
	if _, err := DecodePFCPDatagram(bundled[:len(bundled)-1]); err == nil {
		t.Fatal("accepted malformed last bundled message")
	}
}
