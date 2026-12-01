// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"bytes"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// testIdentity: this AMF serves set 1 only, and slice SST=1/SD=000001
// plus SST=2 (no SD) on PLMN 001/01.
func testIdentity() AMFIdentity {
	plmn := []byte{0x00, 0xf1, 0x10}
	return AMFIdentity{
		AMFName:      "amf-test",
		ServedGUAMIs: []ServedGUAMI{{PLMN: plmn, AMFRegionID: 0x02, AMFSetID: 1, AMFPointer: 0}},
		PLMNSupportList: []PLMNSupport{{
			PLMN: plmn,
			SNSSAIs: []SNSSAI{
				{SST: 1, SD: []byte{0x00, 0x00, 0x01}},
				{SST: 2},
			},
		}},
	}
}

// guti builds a 5G-GUTI hex string whose GUAMI carries the given set ID.
// Layout: 3 octets PLMN | RegionID | SetID(10)||Pointer(6) | 4 octets TMSI.
func guti(setID uint16) string {
	b := []byte{
		0x00, 0xf1, 0x10, // PLMN
		0x02,                               // AMFRegionID
		byte(setID >> 2), byte(setID << 6), // SetID(10) || Pointer(6)
		0xde, 0xad, 0xbe, 0xef, // 5G-TMSI
	}
	const hexdig = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexdig[c>>4], hexdig[c&0x0f])
	}
	return string(out)
}

func TestDecideRerouteGUAMI(t *testing.T) {
	id := testIdentity()
	ours := []gmm.NssfSnssai{{SST: 1, SD: "000001"}}

	// GUTI naming a foreign AMF set -> reroute to that set.
	if dec := decideReroute(id, "5G-GUTI", guti(7), ours); !dec.Reroute ||
		dec.AMFSetID != 7 || dec.Reason != "guami-not-served" {
		t.Fatalf("foreign GUAMI: want reroute to set 7, got %+v", dec)
	}
	// GUTI naming OUR set -> serve locally (and never loop to ourselves).
	if dec := decideReroute(id, "5G-GUTI", guti(1), ours); dec.Reroute {
		t.Fatalf("own GUAMI: want serve-locally, got %+v", dec)
	}
	// SUCI initial registration with a servable slice -> serve locally.
	// This is the common case; rerouting it would cost every
	// registration an extra RAN round-trip.
	if dec := decideReroute(id, "SUCI", "0001011234567890", ours); dec.Reroute {
		t.Fatalf("SUCI+servable slice: want serve-locally, got %+v", dec)
	}
	// Malformed GUTI (too short) must not panic or reroute.
	if dec := decideReroute(id, "5G-GUTI", "00f1", ours); dec.Reroute {
		t.Fatalf("short GUTI: want serve-locally, got %+v", dec)
	}
}

func TestServesAnySlice(t *testing.T) {
	id := testIdentity()
	cases := []struct {
		name string
		req  []gmm.NssfSnssai
		want bool
	}{
		{"exact sst+sd", []gmm.NssfSnssai{{SST: 1, SD: "000001"}}, true},
		{"sst only, we have no SD", []gmm.NssfSnssai{{SST: 2}}, true},
		{"right sst, wrong sd", []gmm.NssfSnssai{{SST: 1, SD: "0000ff"}}, false},
		{"unknown sst", []gmm.NssfSnssai{{SST: 9, SD: "000001"}}, false},
		{"partial overlap counts", []gmm.NssfSnssai{{SST: 9}, {SST: 2}}, true},
		{"malformed sd is not a match", []gmm.NssfSnssai{{SST: 1, SD: "zz"}}, false},
	}
	for _, tc := range cases {
		if got := servesAnySlice(id, tc.req); got != tc.want {
			t.Errorf("%s: servesAnySlice = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestDecideRerouteNoNSSF pins the deliberate conservative behaviour:
// with no NSSF to name a target set, an unservable slice is served here
// (and the slice rejected in the Registration Accept) rather than
// rerouted into the void.
func TestDecideRerouteNoNSSF(t *testing.T) {
	id := testIdentity()
	unservable := []gmm.NssfSnssai{{SST: 9, SD: "abcdef"}}
	if dec := decideReroute(id, "SUCI", "0001011234567890", unservable); dec.Reroute {
		t.Fatalf("no NSSF: want serve-locally, got %+v", dec)
	}
}

// TestBuildRerouteNASRequestRoundTrip is the regression test for the
// codec bug this procedure exposed: NGAP-Message is declared with an
// inline builtin (TYPE OCTET STRING) and used to be dropped silently by
// asn1go, which made REROUTE NAS REQUEST unbuildable. Encode and decode
// it back to prove the original InitialUEMessage survives the wire.
func TestBuildRerouteNASRequestRoundTrip(t *testing.T) {
	original := []byte{0x00, 0x0f, 0x40, 0x3c, 0x00, 0x00, 0x04, 0xde, 0xad}
	pdu, err := buildRerouteNASRequest(42, 0, false, original, 7, nil)
	if err != nil {
		t.Fatalf("buildRerouteNASRequest: %v", err)
	}

	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("wire.Decode: %v", err)
	}
	if env.Type != wire.InitiatingMessage {
		t.Fatalf("envelope type = %v, want InitiatingMessage", env.Type)
	}
	if env.ProcedureCode != procCodeRerouteNASRequest {
		t.Fatalf("procedureCode = %d, want %d",
			env.ProcedureCode, procCodeRerouteNASRequest)
	}

	var got genngap.RerouteNASRequest
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("UnmarshalAPER: %v", err)
	}

	var sawMsg, sawSetID, sawRanID bool
	for i := range got.ProtocolIEs {
		ie := &got.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdNGAPMessage):
			sawMsg = true
			if ie.Value.NGAPMessage == nil {
				t.Fatal("NGAP-Message IE present but value is nil")
			}
			if !bytes.Equal(*ie.Value.NGAPMessage, original) {
				t.Fatalf("NGAP-Message = %x, want %x",
					*ie.Value.NGAPMessage, original)
			}
		case int64(genngap.IdAMFSetID):
			sawSetID = true
			bs := *ie.Value.AMFSetID
			if bs.BitLength != 10 {
				t.Fatalf("AMFSetID bit length = %d, want 10", bs.BitLength)
			}
			// MSB-aligned 10-bit value.
			v := (uint16(bs.Bytes[0])<<8 | uint16(bs.Bytes[1])) >> 6
			if v != 7 {
				t.Fatalf("AMFSetID = %d, want 7", v)
			}
		case int64(genngap.IdRANUENGAPID):
			sawRanID = true
			if int64(*ie.Value.RANUENGAPID) != 42 {
				t.Fatalf("RAN-UE-NGAP-ID = %d, want 42", *ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdAMFUENGAPID):
			t.Fatal("AMF-UE-NGAP-ID must be absent: we reroute before allocating one")
		}
	}
	if !sawMsg || !sawSetID || !sawRanID {
		t.Fatalf("missing mandatory IEs: ngapMsg=%v setID=%v ranID=%v",
			sawMsg, sawSetID, sawRanID)
	}
}
