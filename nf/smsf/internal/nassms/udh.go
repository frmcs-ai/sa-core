// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// udh.go — the TP-User-Data-Header (TS 23.040 §9.2.3.24) and the
// concatenated-short-message information elements:
//
//	IEI 0x00 — Concatenated short messages, 8-bit reference number
//	           (TS 23.040 §9.2.3.24.1): ref(1) + total(1) + seq(1)
//	IEI 0x08 — Concatenated short message, 16-bit reference number
//	           (TS 23.040 §9.2.3.24.8): ref(2) + total(1) + seq(1)
//
// Both sides are covered: ParseConcat walks a received UDH (MO
// reassembly), ConcatUDH8 builds the header for MT segmentation.
package nassms

// UDH Information-Element Identifiers — TS 23.040 §9.2.3.24 table.
const (
	// UDHIEConcat8 — Concatenated short messages, 8-bit reference
	// number (TS 23.040 §9.2.3.24.1).
	UDHIEConcat8 = 0x00
	// UDHIEConcat16 — Concatenated short message, 16-bit reference
	// number (TS 23.040 §9.2.3.24.8).
	UDHIEConcat16 = 0x08
)

// ConcatInfo is a decoded concatenation IE (TS 23.040 §9.2.3.24.1 /
// §9.2.3.24.8): the reference number that ties the segments of one
// concatenated short message together, the total number of parts, and
// this segment's 1-based sequence number.
type ConcatInfo struct {
	Ref   uint16 // modulo-256 (8-bit IE) or modulo-65536 (16-bit IE) counter
	Total int    // octet "maximum number of short messages" — constant per message
	Seq   int    // octet "sequence number of the current short message" — 1..Total
	Ref16 bool   // true when carried in the 16-bit-reference IE (IEI 0x08)
}

// ParseConcat walks the UDH information elements (IEI + IEDL + IED,
// TS 23.040 §9.2.3.24) of a TP-UDH content (the bytes AFTER the UDHL
// octet, i.e. SMSSubmitTPDU.UDH) and returns the first valid
// concatenation IE. Per TS 23.040 §9.2.3.24.1 / §9.2.3.24.8, an IE
// whose total is zero, or whose sequence number is zero or greater
// than the total, is ignored as a whole; a malformed/truncated UDH
// yields nil (the message is then treated as an ordinary single-part
// short message).
func ParseConcat(udh []byte) *ConcatInfo {
	for off := 0; off+2 <= len(udh); {
		iei := udh[off]
		iedl := int(udh[off+1])
		off += 2
		if off+iedl > len(udh) {
			return nil // truncated IE — stop walking
		}
		ied := udh[off : off+iedl]
		off += iedl
		switch {
		case iei == UDHIEConcat8 && iedl == 3:
			c := &ConcatInfo{Ref: uint16(ied[0]), Total: int(ied[1]), Seq: int(ied[2])}
			if c.valid() {
				return c
			}
		case iei == UDHIEConcat16 && iedl == 4:
			// Octets 1-2 carry the 16-bit reference (TS 23.040
			// §9.2.3.24.8), high octet first.
			c := &ConcatInfo{
				Ref:   uint16(ied[0])<<8 | uint16(ied[1]),
				Total: int(ied[2]),
				Seq:   int(ied[3]),
				Ref16: true,
			}
			if c.valid() {
				return c
			}
		}
	}
	return nil
}

// valid applies the receive-side ignore rules of TS 23.040
// §9.2.3.24.1 / §9.2.3.24.8: total zero, or seq zero / greater than
// total ⇒ "the receiving entity shall ignore the whole Information
// Element".
func (c *ConcatInfo) valid() bool {
	return c.Total >= 1 && c.Seq >= 1 && c.Seq <= c.Total
}

// ConcatUDH8 builds the UDH content (WITHOUT the leading UDHL octet —
// the encoder prepends it) carrying the 8-bit-reference concatenation
// IE (TS 23.040 §9.2.3.24.1): IEI 0x00, IEDL 3, ref, total, seq.
func ConcatUDH8(ref byte, total, seq int) []byte {
	return []byte{UDHIEConcat8, 0x03, ref, byte(total), byte(seq)}
}

// Per-segment capacities with the 6-octet 8-bit-reference concat UDH
// (UDHL + IEI + IEDL + ref + total + seq) — TS 23.040 §9.2.3.24.1:
// "the maximum length of the short message within the TP-UD field is
// 153 (160-7) characters" for GSM 7-bit and "67 ((140-6)/2)
// characters" for UCS2. maxConcatParts is the range of the total
// octet (§9.2.3.24.1 octet 2: 0 to 255, starting at 1).
const (
	segGSM7Septets  = 153
	segUCS2Units    = 67
	maxConcatParts  = 255
	singleGSM7Max   = 160 // TP-UDL septet ceiling of one TPDU — TS 23.040 §9.2.3.16
	singleUCS2Bytes = 140 // TP-UD octet ceiling of one TPDU — TS 23.040 §9.2.3.16
)

// splitGSM7 chunks encoded septets into concatenation segments of at
// most segGSM7Septets, never splitting an escape sequence
// (TS 23.040 §9.2.3.24.1 — "A character represented by an
// escape-sequence shall not be split in the middle").
func splitGSM7(septets []byte) [][]byte {
	var parts [][]byte
	for len(septets) > 0 {
		n := segGSM7Septets
		if n > len(septets) {
			n = len(septets)
		}
		if n < len(septets) && septets[n-1] == 0x1B {
			n-- // keep ESC + extension septet together
		}
		parts = append(parts, septets[:n])
		septets = septets[n:]
	}
	return parts
}

// splitUCS2 chunks UTF-16 code units into concatenation segments of
// at most segUCS2Units, never splitting a character in the middle
// (TS 23.040 §9.2.3.24.1 — "A UCS2 character shall not be split in
// the middle"; a UTF-16 surrogate pair is kept together).
func splitUCS2(units []uint16) [][]uint16 {
	var parts [][]uint16
	for len(units) > 0 {
		n := segUCS2Units
		if n > len(units) {
			n = len(units)
		}
		if n < len(units) && units[n-1] >= 0xD800 && units[n-1] <= 0xDBFF {
			n-- // keep the surrogate pair together
		}
		parts = append(parts, units[:n])
		units = units[n:]
	}
	return parts
}
