// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package pfcp

import (
	"bytes"
	"testing"
)

// TS 29.244 v19.5.0 §8.2.19 and §8.2.41 define three trigger
// octets. Rel-19 bits REEMR/UPINT (Reporting Triggers) and EVEQU through
// UPINT (Usage Report Trigger) must not be truncated by the codec.
func TestRel19TriggerIEsUseThreeOctets(t *testing.T) {
	tests := []struct {
		name   string
		encode func(uint32) []byte
		decode func([]byte) (uint32, error)
	}{
		{
			name: "ReportingTriggers",
			encode: func(flags uint32) []byte {
				return (&ReportingTriggers{Flags: flags}).EncodeBytes()
			},
			decode: func(wire []byte) (uint32, error) {
				var got ReportingTriggers
				err := got.DecodeBytes(wire)
				return got.Flags, err
			},
		},
		{
			name: "UsageReportTrigger",
			encode: func(flags uint32) []byte {
				return (&UsageReportTrigger{Flags: flags}).EncodeBytes()
			},
			decode: func(wire []byte) (uint32, error) {
				var got UsageReportTrigger
				err := got.DecodeBytes(wire)
				return got.Flags, err
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const flags = uint32(0xA55A03)
			wire := tc.encode(flags)
			if want := []byte{0xA5, 0x5A, 0x03}; !bytes.Equal(wire, want) {
				t.Fatalf("wire=%x, want %x", wire, want)
			}
			got, err := tc.decode(wire)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got != flags {
				t.Fatalf("flags=%#06x, want %#06x", got, flags)
			}
			got, err = tc.decode(wire[:2])
			if err != nil || got != 0xA55A00 {
				t.Fatalf("two-octet compatibility decode: flags=%#06x err=%v", got, err)
			}
			if wire := tc.encode(0xA55A00); !bytes.Equal(wire, []byte{0xA5, 0x5A}) {
				t.Fatalf("zero extension octet was not omitted: %x", wire)
			}
		})
	}
}
