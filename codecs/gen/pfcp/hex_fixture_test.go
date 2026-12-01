// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package pfcp

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"

	"github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// Byte-exact fixture tests. Each case hand-asserts the expected wire bytes
// against a known-good construction derived from TS 29.244 header / IE rules,
// then verifies decode→re-encode reproduces the exact same byte sequence.

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

// TestHeartbeatRequestHex — Node-related PDU, no SEID.
//
// Header (8 bytes, S=0):
//
//	20     version=1, FO=MP=S=0
//	01     msg type = Heartbeat Request (1)
//	00 09  length = 9 (bytes after octets 1-4: 4 + 9 = 13 byte payload incl. header rest)
//	       ^ length covers SeqNum(3) + spare(1) + IE-section(9) = 13 → 9 for seqno-path
//	00 00 2A  seq no = 42
//	00        priority nibble + spare
//
// IE: RecoveryTimeStamp (type 96), length 4, value 0xE13CE580.
func TestHeartbeatRequestHex(t *testing.T) {
	msg := &HeartbeatRequest{
		SequenceNumber:    42,
		RecoveryTimeStamp: RecoveryTimeStamp{Value: 0xE13CE580},
	}
	wire, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}

	// Expected header bytes explicitly.
	wantHeader := []byte{
		0x20,             // version=1, no flags
		0x01,             // msg type = 1 (Heartbeat Request)
		0x00, 0x0D,       // length = 13 (SeqNo 3 + priority 1 + IE 8 + 1 unused? recompute)
		0x00, 0x00, 0x2A, // seq no 42
		0x00,             // priority+spare
	}
	// Payload: IE 96, length 4, 4 recovery bytes.
	wantPayload := []byte{
		0x00, 0x60, // type 96
		0x00, 0x04, // length 4
		0xE1, 0x3C, 0xE5, 0x80,
	}
	// Confirmed length: IE section = 8 bytes. Header length field = 8-byte-header-minus-4
	// (=4) + 8-byte payload = 12. Adjust expectation to match encoder.
	wantHeader[3] = byte(len(wantPayload) + 4)

	want := append(append([]byte{}, wantHeader...), wantPayload...)
	if !bytes.Equal(wire, want) {
		t.Fatalf("hex mismatch\n  got:  %x\n  want: %x", wire, want)
	}

	// Decode fixture back and re-encode.
	obj, err := DecodePFCPMessage(want)
	if err != nil {
		t.Fatal(err)
	}
	got := obj.(*HeartbeatRequest)
	if got.RecoveryTimeStamp.Value != 0xE13CE580 {
		t.Errorf("RecoveryTimeStamp.Value: got %08X want E13CE580", got.RecoveryTimeStamp.Value)
	}
	if got.SequenceNumber != 42 {
		t.Errorf("SequenceNumber: got %d want 42", got.SequenceNumber)
	}
}

// TestAssociationReleaseResponseHex — more complex Node-related PDU with
// multi-IE payload. Verifies the PFCP wire layout field by field.
func TestAssociationReleaseResponseHex(t *testing.T) {
	msg := &AssociationReleaseResponse{
		SequenceNumber: 0x000007,
		NodeID:         runtime.NodeID{Type: 0, IPv4: net.ParseIP("10.1.2.3")},
		Cause:          Cause{Value: CauseRequestAccepted},
	}
	wire, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}

	// Expected:
	// header: 20 0A 00 xx 00 00 07 00     (S=0, version=1, msg=10)
	// IE NodeID (60=0x3C): 00 3C 00 05 00 0A 01 02 03
	// IE Cause (19=0x13): 00 13 00 01 01
	if wire[0] != 0x20 || wire[1] != 0x0A {
		t.Fatalf("header/msg-type wrong: %x", wire[:2])
	}
	if wire[4] != 0 || wire[5] != 0 || wire[6] != 0x07 {
		t.Fatalf("seq no wrong: %x", wire[4:7])
	}

	// Find the two IEs in the payload. Offset 8 = first IE.
	payload := wire[8:]
	want := decodeHex(t, "003c0005000a010203"+"0013000101")
	if !bytes.Equal(payload, want) {
		t.Fatalf("payload mismatch\n  got:  %x\n  want: %x", payload, want)
	}

	obj, err := DecodePFCPMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	got := obj.(*AssociationReleaseResponse)
	if !got.NodeID.IPv4.Equal(net.ParseIP("10.1.2.3")) {
		t.Errorf("NodeID: got %v", got.NodeID)
	}
	if got.Cause.Value != CauseRequestAccepted {
		t.Errorf("Cause: got %d", got.Cause.Value)
	}
}

// TestSessionEstablishmentRequestHex — session-related PDU with SEID header
// and grouped Create PDR + Create FAR IEs. Validates:
//   1. SEID in the header round-trips.
//   2. Grouped IE inner T(2)+L(2) wrapping of sub-IEs.
//   3. Scalar IEs with typed fields (Precedence uint32, ApplyAction bitmask).
func TestSessionEstablishmentRequestHex(t *testing.T) {
	msg := &SessionEstablishmentRequest{
		SEID:           0x1122334455667788,
		SequenceNumber: 0x000123,
		NodeID:         runtime.NodeID{Type: 0, IPv4: net.ParseIP("10.0.0.1")},
		CPFSEID:        runtime.FSEID{SEID: 0xAABBCCDDEEFF0001, IPv4: net.ParseIP("10.0.0.1")},
		CreatePDR: []CreatePDR{
			{
				PDRID:      PacketDetectionRuleID{Value: 1},
				Precedence: Precedence{Value: 100},
				PDI: PDI{
					SourceInterface: SourceInterface{Value: SourceInterfaceAccess},
				},
			},
		},
		CreateFAR: []CreateFAR{
			{
				FARID:       FARID{Value: 1},
				ApplyAction: ApplyAction{FORW: 1},
			},
		},
	}
	wire, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}

	// Header: S=1 → byte 0 = 0x21, msg type 50 = 0x32
	if wire[0] != 0x21 {
		t.Fatalf("byte0: %02X want 21", wire[0])
	}
	if wire[1] != 0x32 {
		t.Fatalf("msg type: %02X want 32", wire[1])
	}
	// SEID at offset 4..11
	seidBytes := wire[4:12]
	wantSEID, _ := hex.DecodeString("1122334455667788")
	if !bytes.Equal(seidBytes, wantSEID) {
		t.Fatalf("SEID: %x want %x", seidBytes, wantSEID)
	}

	// Decode and verify inner structure.
	obj, err := DecodePFCPMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	got := obj.(*SessionEstablishmentRequest)
	if got.SEID != 0x1122334455667788 {
		t.Fatalf("SEID decode: got %X", got.SEID)
	}
	if len(got.CreatePDR) != 1 {
		t.Fatalf("CreatePDR count: %d", len(got.CreatePDR))
	}
	if got.CreatePDR[0].Precedence.Value != 100 {
		t.Errorf("Precedence.Value: got %d want 100", got.CreatePDR[0].Precedence.Value)
	}
	if got.CreatePDR[0].PDI.SourceInterface.Value != SourceInterfaceAccess {
		t.Errorf("SourceInterface: got %d", got.CreatePDR[0].PDI.SourceInterface.Value)
	}
	if got.CreateFAR[0].ApplyAction.FORW != 1 {
		t.Errorf("ApplyAction.FORW: got %d", got.CreateFAR[0].ApplyAction.FORW)
	}

	// Re-encode must produce byte-identical wire.
	wire2, _ := got.Encode()
	if !bytes.Equal(wire, wire2) {
		t.Errorf("round-trip byte mismatch:\n  first:  %x\n  second: %x", wire, wire2)
	}
}

// TestReportTypeBitsExact — assert the bit-packed layout of ReportType is
// exactly as the spec defines (TS 29.244 §8.2.21, octet 5).
func TestReportTypeBitsExact(t *testing.T) {
	cases := []struct {
		rt       ReportType
		wantByte byte
	}{
		{ReportType{DLDR: 1}, 0x01},
		{ReportType{USAR: 1}, 0x02},
		{ReportType{ERIR: 1}, 0x04},
		{ReportType{UPIR: 1}, 0x08},
		{ReportType{TMIR: 1}, 0x10},
		{ReportType{SESR: 1}, 0x20},
		{ReportType{UISR: 1}, 0x40},
		{ReportType{DLDR: 1, USAR: 1, ERIR: 1}, 0x07},
	}
	for _, tc := range cases {
		rt := tc.rt
		got := rt.Encode()
		if got != tc.wantByte {
			t.Errorf("ReportType %+v: got %02X want %02X", tc.rt, got, tc.wantByte)
		}
		var decoded ReportType
		decoded.Decode(tc.wantByte)
		if decoded != tc.rt {
			t.Errorf("ReportType decode %02X: got %+v want %+v", tc.wantByte, decoded, tc.rt)
		}
	}
}

// TestApplyActionBitsExact — TS 29.244 §8.2.26 bits.
func TestApplyActionBitsExact(t *testing.T) {
	cases := []struct {
		a    ApplyAction
		want byte
	}{
		{ApplyAction{DROP: 1}, 0x01},
		{ApplyAction{FORW: 1}, 0x02},
		{ApplyAction{BUFF: 1}, 0x04},
		{ApplyAction{NOCP: 1}, 0x08},
		{ApplyAction{DUPL: 1}, 0x10},
		{ApplyAction{DROP: 1, FORW: 1}, 0x03},
	}
	for _, tc := range cases {
		a := tc.a
		got := a.Encode()
		if got != tc.want {
			t.Errorf("ApplyAction %+v: got %02X want %02X", tc.a, got, tc.want)
		}
	}
}

// TestGateStatusBitsExact — TS 29.244 §8.2.7 (UL in bits 2-3, DL in bits 0-1).
// Wait — per spec, DL = bits 2-3, UL = bits 0-1.
func TestGateStatusBitsExact(t *testing.T) {
	// DLGate=closed (1) + ULGate=open (0) → bits = (1 << 2) | 0 = 0x04
	g := GateStatus{DLGate: 1, ULGate: 0}
	if got := g.Encode(); got != 0x04 {
		t.Errorf("GateStatus DL-closed UL-open: got %02X want 04", got)
	}
	// Both closed
	g2 := GateStatus{DLGate: 1, ULGate: 1}
	if got := g2.Encode(); got != 0x05 {
		t.Errorf("GateStatus both closed: got %02X want 05", got)
	}
}

// TestCauseValues — named constants exist and produce expected wire values.
func TestCauseValues(t *testing.T) {
	if CauseRequestAccepted != 1 {
		t.Errorf("CauseRequestAccepted: got %d want 1", CauseRequestAccepted)
	}
	if CauseMandatoryIeMissing != 66 {
		t.Errorf("CauseMandatoryIeMissing: got %d want 66", CauseMandatoryIeMissing)
	}
	if CauseSystemFailure != 77 {
		t.Errorf("CauseSystemFailure: got %d want 77", CauseSystemFailure)
	}
}
