// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nassms

import (
	"bytes"
	"strings"
	"testing"
)

// TestParseConcat_WirePins pins the concatenation-IE wire formats of
// TS 23.040 §9.2.3.24.1 (IEI 0x00) and §9.2.3.24.8 (IEI 0x08).
func TestParseConcat_WirePins(t *testing.T) {
	cases := []struct {
		name string
		udh  []byte
		want *ConcatInfo
	}{
		{"8-bit ref", []byte{0x00, 0x03, 0x2A, 0x03, 0x01},
			&ConcatInfo{Ref: 0x2A, Total: 3, Seq: 1}},
		{"16-bit ref", []byte{0x08, 0x04, 0x01, 0x2A, 0x05, 0x05},
			&ConcatInfo{Ref: 0x012A, Total: 5, Seq: 5, Ref16: true}},
		{"concat after another IE", []byte{0x04, 0x02, 0x0B, 0x84, 0x00, 0x03, 0x7F, 0x02, 0x02},
			&ConcatInfo{Ref: 0x7F, Total: 2, Seq: 2}},
		// Ignore rules — §9.2.3.24.1: total zero / seq zero / seq >
		// total ⇒ ignore the whole IE.
		{"total zero ignored", []byte{0x00, 0x03, 0x2A, 0x00, 0x01}, nil},
		{"seq zero ignored", []byte{0x00, 0x03, 0x2A, 0x03, 0x00}, nil},
		{"seq beyond total ignored", []byte{0x00, 0x03, 0x2A, 0x03, 0x04}, nil},
		{"truncated IE", []byte{0x00, 0x03, 0x2A}, nil},
		{"empty UDH", nil, nil},
		{"unrelated IE only", []byte{0x01, 0x02, 0x00, 0x00}, nil},
	}
	for _, tc := range cases {
		got := ParseConcat(tc.udh)
		if tc.want == nil {
			if got != nil {
				t.Errorf("%s: ParseConcat = %+v, want nil", tc.name, got)
			}
			continue
		}
		if got == nil || *got != *tc.want {
			t.Errorf("%s: ParseConcat = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestConcatUDH8_RoundTrip pins the built UDH content and its parse.
func TestConcatUDH8_RoundTrip(t *testing.T) {
	udh := ConcatUDH8(0xC3, 4, 2)
	if want := []byte{0x00, 0x03, 0xC3, 0x04, 0x02}; !bytes.Equal(udh, want) {
		t.Fatalf("ConcatUDH8 = % X, want % X", udh, want)
	}
	c := ParseConcat(udh)
	if c == nil || c.Ref != 0xC3 || c.Total != 4 || c.Seq != 2 || c.Ref16 {
		t.Fatalf("round-trip ParseConcat = %+v", c)
	}
}

// decodeDeliverTPDU walks an SMS-DELIVER TPDU (TS 23.040 §9.2.2.1)
// and returns its decoded text + UDH.
func decodeDeliverTPDU(t *testing.T, tpdu []byte) (text string, udh []byte) {
	t.Helper()
	first := tpdu[0]
	if first&0x03 != 0x00 {
		t.Fatalf("TP-MTI = %d, want 0 (SMS-DELIVER)", first&0x03)
	}
	udhi := first&0x40 != 0
	_, oaBytes := DecodeAddress(tpdu, 1)
	off := 1 + oaBytes + 1 // TP-OA + TP-PID.
	dcs := tpdu[off]
	off += 1 + 7 // TP-DCS + TP-SCTS.
	udl := int(tpdu[off])
	off++
	ud := tpdu[off:]
	var body []byte
	if udhi {
		udhl := int(ud[0])
		udh = ud[1 : 1+udhl]
		body = ud[1+udhl:]
	} else {
		body = ud
	}
	enc := "gsm7"
	if dcs == 0x08 {
		enc = "ucs2"
	}
	text, err := DecodeUserData(enc, udl, udh, body)
	if err != nil {
		t.Fatalf("DecodeUserData: %v", err)
	}
	return text, udh
}

// TestEncodeSMSDeliverSegments_SinglePartByteIdentical pins the
// legacy single-part behavior: a fitting payload produces exactly the
// EncodeSMSDeliver TPDU (GSM-7 boundary 160 septets, UCS2 boundary 70
// characters — TS 23.040 §9.2.3.16).
func TestEncodeSMSDeliverSegments_SinglePartByteIdentical(t *testing.T) {
	var scts [7]byte
	for _, text := range []string{
		"short one",
		strings.Repeat("a", 160),           // exactly one full GSM-7 TPDU
		strings.Repeat("好", 70),            // exactly one full UCS2 TPDU
		"mixed 好 content under the limits", // UCS2, short
	} {
		segs, err := EncodeSMSDeliverSegments("+447700900123", text, scts, 0x11)
		if err != nil {
			t.Fatalf("EncodeSMSDeliverSegments(%q): %v", text, err)
		}
		if len(segs) != 1 {
			t.Fatalf("%q: %d segments, want 1", text, len(segs))
		}
		if want := EncodeSMSDeliver("+447700900123", text, scts); !bytes.Equal(segs[0], want) {
			t.Fatalf("%q: single-part segment differs from EncodeSMSDeliver:\n got % X\nwant % X", text, segs[0], want)
		}
	}
}

// TestEncodeSMSDeliverSegments_GSM7 splits a 161-character GSM-7 text
// into 153+8 (TS 23.040 §9.2.3.24.1: 160-7 per segment) and pins the
// per-segment UDH; every segment decodes back and the concatenation
// reassembles the original text.
func TestEncodeSMSDeliverSegments_GSM7(t *testing.T) {
	var scts [7]byte
	text := strings.Repeat("x", 161)
	segs, err := EncodeSMSDeliverSegments("+447700900123", text, scts, 0x2A)
	if err != nil {
		t.Fatalf("EncodeSMSDeliverSegments: %v", err)
	}
	if len(segs) != 2 {
		t.Fatalf("%d segments, want 2", len(segs))
	}
	wantParts := []int{153, 8}
	var joined string
	for i, seg := range segs {
		if seg[0] != 0x40 {
			t.Fatalf("segment %d first octet = 0x%02X, want 0x40 (SMS-DELIVER + TP-UDHI)", i, seg[0])
		}
		part, udh := decodeDeliverTPDU(t, seg)
		if want := []byte{0x00, 0x03, 0x2A, 0x02, byte(i + 1)}; !bytes.Equal(udh, want) {
			t.Fatalf("segment %d UDH = % X, want % X", i, udh, want)
		}
		if len(part) != wantParts[i] {
			t.Fatalf("segment %d body = %d chars, want %d", i, len(part), wantParts[i])
		}
		joined += part
	}
	if joined != text {
		t.Fatalf("reassembled text differs from original (%d vs %d chars)", len(joined), len(text))
	}
}

// TestEncodeSMSDeliverSegments_GSM7EscapeBoundary places a
// two-septet escape character ('€', ESC + 0x65) across the 153-septet
// boundary and verifies it is not split (TS 23.040 §9.2.3.24.1 — "A
// character represented by an escape-sequence shall not be split in
// the middle"): the first segment carries 152 septets instead.
func TestEncodeSMSDeliverSegments_GSM7EscapeBoundary(t *testing.T) {
	var scts [7]byte
	// 152 single-septet chars, then '€' (septets 153-154), then filler
	// beyond one TPDU.
	text := strings.Repeat("a", 152) + "€" + strings.Repeat("b", 20)
	segs, err := EncodeSMSDeliverSegments("+447700900123", text, scts, 0x01)
	if err != nil {
		t.Fatalf("EncodeSMSDeliverSegments: %v", err)
	}
	if len(segs) != 2 {
		t.Fatalf("%d segments, want 2", len(segs))
	}
	part1, _ := decodeDeliverTPDU(t, segs[0])
	part2, _ := decodeDeliverTPDU(t, segs[1])
	if part1 != strings.Repeat("a", 152) {
		t.Fatalf("segment 1 = %q…, want 152×'a' (ESC pair must move to segment 2)", part1[:10])
	}
	if part1+part2 != text {
		t.Fatalf("reassembled text differs from original")
	}
}

// TestEncodeSMSDeliverSegments_UCS2 splits a 71-character UCS2 text
// into 67+4 (TS 23.040 §9.2.3.24.1: (140-6)/2 per segment) and
// round-trips it, including a surrogate pair kept whole.
func TestEncodeSMSDeliverSegments_UCS2(t *testing.T) {
	var scts [7]byte
	text := strings.Repeat("好", 71)
	segs, err := EncodeSMSDeliverSegments("+447700900123", text, scts, 0x42)
	if err != nil {
		t.Fatalf("EncodeSMSDeliverSegments: %v", err)
	}
	if len(segs) != 2 {
		t.Fatalf("%d segments, want 2", len(segs))
	}
	part1, udh := decodeDeliverTPDU(t, segs[0])
	if want := []byte{0x00, 0x03, 0x42, 0x02, 0x01}; !bytes.Equal(udh, want) {
		t.Fatalf("segment 1 UDH = % X, want % X", udh, want)
	}
	if len([]rune(part1)) != 67 {
		t.Fatalf("segment 1 = %d chars, want 67", len([]rune(part1)))
	}
	part2, _ := decodeDeliverTPDU(t, segs[1])
	if part1+part2 != text {
		t.Fatalf("reassembled UCS2 text differs from original")
	}

	// Surrogate pair (🌍 = 2 UTF-16 units) straddling the 67-unit
	// boundary must not be split.
	text = strings.Repeat("好", 66) + "🌍" + strings.Repeat("好", 10)
	segs, err = EncodeSMSDeliverSegments("+447700900123", text, scts, 0x43)
	if err != nil {
		t.Fatalf("EncodeSMSDeliverSegments (surrogate): %v", err)
	}
	var joined string
	for _, seg := range segs {
		part, _ := decodeDeliverTPDU(t, seg)
		joined += part
	}
	if joined != text {
		t.Fatalf("surrogate-boundary reassembly differs from original")
	}
}

// TestEncodeMTDeliverSegments verifies the full-stack segmentation:
// incrementing RP references (one RP transaction per segment,
// TS 24.011 §8.2.3), same TI, and a single-segment result
// byte-identical to EncodeMTDeliver.
func TestEncodeMTDeliverSegments(t *testing.T) {
	var scts [7]byte

	// Single-part pin.
	one, err := EncodeMTDeliverSegments(0x00, 0x01, "+12065550100", "+447700900123", "short", scts, 0x99)
	if err != nil {
		t.Fatalf("EncodeMTDeliverSegments: %v", err)
	}
	if len(one) != 1 || !bytes.Equal(one[0], EncodeMTDeliver(0x00, 0x01, "+12065550100", "+447700900123", "short", scts)) {
		t.Fatalf("single-segment MT stack differs from EncodeMTDeliver")
	}

	// Multi-part: 3 segments (153+153+14), RP refs 0x05,0x06,0x07.
	text := strings.Repeat("z", 320)
	segs, err := EncodeMTDeliverSegments(0x00, 0x05, "+12065550100", "+447700900123", text, scts, 0x77)
	if err != nil {
		t.Fatalf("EncodeMTDeliverSegments: %v", err)
	}
	if len(segs) != 3 {
		t.Fatalf("%d segments, want 3", len(segs))
	}
	var joined string
	for i, n1 := range segs {
		cp, err := DecodeCP(n1)
		if err != nil {
			t.Fatalf("segment %d DecodeCP: %v", i, err)
		}
		rp, err := DecodeRP(cp.UserData)
		if err != nil {
			t.Fatalf("segment %d DecodeRP: %v", i, err)
		}
		if rp.Reference != byte(0x05+i) {
			t.Fatalf("segment %d RP ref = 0x%02X, want 0x%02X", i, rp.Reference, 0x05+i)
		}
		part, udh := decodeDeliverTPDU(t, rp.UserData)
		c := ParseConcat(udh)
		if c == nil || c.Ref != 0x77 || c.Total != 3 || c.Seq != i+1 {
			t.Fatalf("segment %d concat IE = %+v, want ref 0x77 %d/3", i, c, i+1)
		}
		joined += part
	}
	if joined != text {
		t.Fatalf("reassembled MT text differs from original")
	}
}

// TestDecodeUplinkMessage_SinglePartUnchanged pins that the legacy MO
// vector (same bytes as app_test.go's moRelayPayload) decodes with a
// nil Concat and identical fields via both entrypoints.
func TestDecodeUplinkMessage_SinglePartUnchanged(t *testing.T) {
	payload := []byte{
		0x00, 0x42, 0x00, 0x00, 0x0B,
		0x01, 0x00, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x04, 0x02, 0x48, 0x69,
	}
	up, err := DecodeUplinkMessage(payload)
	if err != nil {
		t.Fatalf("DecodeUplinkMessage: %v", err)
	}
	if up.Concat != nil {
		t.Fatalf("single-part message decoded with Concat = %+v", up.Concat)
	}
	dest, text, rpRef, err := DecodeUplinkWithRef(payload)
	if err != nil {
		t.Fatalf("DecodeUplinkWithRef: %v", err)
	}
	if dest != up.Dest || text != up.Text || rpRef != up.RPRef {
		t.Fatalf("entrypoints disagree: (%q,%q,%d) vs (%q,%q,%d)",
			dest, text, rpRef, up.Dest, up.Text, up.RPRef)
	}
	if up.Dest != "+123" || up.Text != "Hi" || up.RPRef != 0x42 {
		t.Fatalf("decoded = {%q %q %d}, want {+123 Hi 0x42}", up.Dest, up.Text, up.RPRef)
	}
}

// TestDecodeUplinkMessage_ConcatSegment decodes an MO SMS-SUBMIT
// segment carrying the 8-bit concatenation UDH (8-bit-data DCS) and a
// GSM-7 segment with fill bits (the 6-octet TP-UDH field pads 1 fill
// bit to the septet boundary — TS 23.040 §9.2.3.24).
func TestDecodeUplinkMessage_ConcatSegment(t *testing.T) {
	// RP-DATA(MS→net) ref 0x10 → SMS-SUBMIT UDHI, DA=+123, DCS=8-bit,
	// UD = UDHL(5) + concat(ref 0x55, 2/1) + "Hi ".
	seg := []byte{
		0x00, 0x10, 0x00, 0x00, 0x12,
		0x41, 0x00, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x04,
		0x09, // TP-UDL: 6 UDH octets + 3 body octets
		0x05, 0x00, 0x03, 0x55, 0x02, 0x01,
		'H', 'i', ' ',
	}
	up, err := DecodeUplinkMessage(seg)
	if err != nil {
		t.Fatalf("DecodeUplinkMessage: %v", err)
	}
	if up.Dest != "+123" || up.Text != "Hi " || up.RPRef != 0x10 {
		t.Fatalf("decoded = {%q %q %d}, want {+123 'Hi ' 0x10}", up.Dest, up.Text, up.RPRef)
	}
	if up.Concat == nil || up.Concat.Ref != 0x55 || up.Concat.Total != 2 || up.Concat.Seq != 1 {
		t.Fatalf("Concat = %+v, want ref 0x55 1/2", up.Concat)
	}

	// GSM-7 with UDH: body septets shifted by 1 fill bit.
	body := packSeptetsFill([]byte{'h' & 0x7F, 'e' & 0x7F, 'y' & 0x7F}, 1)
	tpdu := []byte{0x41, 0x00, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x00}
	tpdu = append(tpdu, byte(7+3)) // TP-UDL septets: 7 (UDH+fill) + 3 body
	tpdu = append(tpdu, 0x05, 0x00, 0x03, 0x66, 0x02, 0x02)
	tpdu = append(tpdu, body...)
	rp := []byte{0x00, 0x11, 0x00, 0x00, byte(len(tpdu))}
	rp = append(rp, tpdu...)
	up, err = DecodeUplinkMessage(rp)
	if err != nil {
		t.Fatalf("DecodeUplinkMessage (gsm7): %v", err)
	}
	if up.Text != "hey" {
		t.Fatalf("gsm7 UDH segment text = %q, want %q (fill-bit handling)", up.Text, "hey")
	}
	if up.Concat == nil || up.Concat.Ref != 0x66 || up.Concat.Seq != 2 {
		t.Fatalf("gsm7 Concat = %+v, want ref 0x66 2/2", up.Concat)
	}
}
