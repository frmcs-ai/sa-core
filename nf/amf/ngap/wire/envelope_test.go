// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package wire

import (
	"bytes"
	"testing"
)

func TestRoundTripInitiatingNGSetup(t *testing.T) {
	original := &Envelope{
		Type:          InitiatingMessage,
		ProcedureCode: 21, // NG Setup (TS 38.413 §9.3.3.2)
		Criticality:   CriticalityReject,
		Value:         []byte{0x01, 0x02, 0x03, 0x04, 0x05},
	}
	b, err := Encode(original)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("decode: %v (bytes=% x)", err, b)
	}
	if got.Type != InitiatingMessage {
		t.Errorf("type: %v", got.Type)
	}
	if got.ProcedureCode != 21 {
		t.Errorf("procedureCode: %d", got.ProcedureCode)
	}
	if got.Criticality != CriticalityReject {
		t.Errorf("criticality: %v", got.Criticality)
	}
	if !bytes.Equal(got.Value, original.Value) {
		t.Errorf("value mismatch: got % x want % x", got.Value, original.Value)
	}
}

func TestRoundTripSuccessfulOutcome(t *testing.T) {
	original := &Envelope{
		Type:          SuccessfulOutcome,
		ProcedureCode: 14, // Initial Context Setup
		Criticality:   CriticalityIgnore,
		Value:         nil,
	}
	b, err := Encode(original)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Type != SuccessfulOutcome {
		t.Errorf("type: %v", got.Type)
	}
	if got.ProcedureCode != 14 {
		t.Errorf("procedureCode: %d", got.ProcedureCode)
	}
	if got.Criticality != CriticalityIgnore {
		t.Errorf("criticality: %v", got.Criticality)
	}
	if len(got.Value) != 0 {
		t.Errorf("want empty value, got % x", got.Value)
	}
}

func TestRoundTripUnsuccessful(t *testing.T) {
	original := &Envelope{
		Type:          UnsuccessfulOutcome,
		ProcedureCode: 21,
		Criticality:   CriticalityNotify,
		Value:         bytes.Repeat([]byte{0xAB}, 200),
	}
	b, err := Encode(original)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(got.Value, original.Value) {
		t.Errorf("long payload round-trip failed")
	}
}

func TestDecodeTruncated(t *testing.T) {
	if _, err := Decode([]byte{}); err == nil {
		t.Error("expected error on empty bytes")
	}
	if _, err := Decode([]byte{0x00}); err == nil {
		t.Error("expected error on 1-byte buffer")
	}
}

func TestEncodeBadProcedureCode(t *testing.T) {
	if _, err := Encode(&Envelope{Type: InitiatingMessage, ProcedureCode: 999}); err == nil {
		t.Error("expected range error")
	}
}

func TestPeekProcedureCode(t *testing.T) {
	// Encode NG Setup (21) and verify the cheap peek matches.
	b, _ := Encode(&Envelope{Type: InitiatingMessage, ProcedureCode: 21, Criticality: CriticalityReject})
	got, ok := PeekProcedureCode(b)
	if !ok || got != 21 {
		t.Errorf("peek: got=%d ok=%v bytes=% x", got, ok, b)
	}
	// Peek an arbitrary code to verify the nibble math.
	b2, _ := Encode(&Envelope{Type: SuccessfulOutcome, ProcedureCode: 29, Criticality: CriticalityIgnore})
	got2, ok := PeekProcedureCode(b2)
	if !ok || got2 != 29 {
		t.Errorf("peek for SuccessfulOutcome/29: got=%d bytes=% x", got2, b2)
	}
}
