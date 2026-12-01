// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// encode.go — the MT (network→UE) direction of the NAS-SMS stack,
// the mirror of codec.go's MO decode:
//
//	CP-DATA (TS 24.011 §8.1) carrying
//	  RP-DATA net→MS (§8.2) carrying
//	    SMS-DELIVER TPDU (TS 23.040 §9.2.2.1) carrying
//	      TP-User-Data (§9.2.3.24, GSM 7-bit / UCS2 per TS 23.038)
//
// plus the CP-ACK / RP-ACK the SMSF returns for an MO uplink
// (TS 24.011 §7.2 / §7.3).
package nassms

import (
	"fmt"
	"unicode/utf16"
)

// reverse maps a rune → GSM 7-bit basic/extension septet(s). Built
// once from gsm7Basic / gsm7Ext.
var gsm7BasicRev = func() map[rune]byte {
	m := make(map[rune]byte, len(gsm7Basic))
	for i, r := range gsm7Basic {
		if _, dup := m[r]; !dup {
			m[r] = byte(i)
		}
	}
	return m
}()

var gsm7ExtRev = func() map[rune]byte {
	m := make(map[rune]byte, len(gsm7Ext))
	for b, r := range gsm7Ext {
		m[r] = b
	}
	return m
}()

// gsm7Encode maps a UTF-8 string to GSM 7-bit septets (unpacked),
// returning the septet slice and the TP-UDL septet count. Characters
// outside the alphabet become '?' (0x3F). Extension characters emit
// the ESC (0x1B) prefix + extension septet.
func gsm7Encode(s string) (septets []byte, udl int) {
	for _, r := range s {
		switch {
		case r == '?':
			septets = append(septets, gsm7BasicRev['?'])
		default:
			if b, ok := gsm7BasicRev[r]; ok {
				septets = append(septets, b)
			} else if e, ok := gsm7ExtRev[r]; ok {
				septets = append(septets, 0x1B, e)
			} else {
				septets = append(septets, gsm7BasicRev['?'])
			}
		}
	}
	return septets, len(septets)
}

// packSeptets packs 7-bit septets into octets (TS 23.038 §6.1.2.1.1),
// the inverse of unpackSeptets.
func packSeptets(septets []byte) []byte {
	return packSeptetsFill(septets, 0)
}

// packSeptetsFill is packSeptets with fillBits zero bits prepended,
// so the first septet lands on the septet boundary after a UDH
// (TS 23.040 §9.2.3.24) — the inverse of unpackSeptetsFrom.
func packSeptetsFill(septets []byte, fillBits uint) []byte {
	var out []byte
	var acc uint16
	bits := fillBits
	for _, s := range septets {
		acc |= uint16(s&0x7F) << bits
		bits += 7
		for bits >= 8 {
			out = append(out, byte(acc&0xFF))
			acc >>= 8
			bits -= 8
		}
	}
	if bits > 0 {
		out = append(out, byte(acc&0xFF))
	}
	return out
}

// EncodeAddress encodes a TP address field (TP-OA/TP-DA) per TS 23.040
// §9.1.2.5: length-in-digits + type-of-address + swapped BCD. A
// leading '+' sets TON=International.
func EncodeAddress(msisdn string) []byte {
	toa := byte(0x81) // TON=unknown(0), NPI=ISDN/telephony(1) + ext bit.
	digits := msisdn
	if len(digits) > 0 && digits[0] == '+' {
		toa = 0x91 // TON=International(1), NPI=ISDN(1) + ext.
		digits = digits[1:]
	}
	var bcd []byte
	for i := 0; i < len(digits); i += 2 {
		lo := digits[i] - '0'
		hi := byte(0x0F) // pad nibble.
		if i+1 < len(digits) {
			hi = digits[i+1] - '0'
		}
		bcd = append(bcd, (hi<<4)|(lo&0x0F))
	}
	out := []byte{byte(len(digits)), toa}
	return append(out, bcd...)
}

// EncodeSMSDeliver builds an SMS-DELIVER TPDU (TS 23.040 §9.2.2.1) for
// MT delivery: TP-MTI=0 (DELIVER), TP-OA=origin, GSM-7 or UCS2 body
// chosen automatically (UCS2 when the text has non-GSM-7 characters).
// scTimestamp is the 7-octet TP-SCTS (§9.2.3.11); pass a fixed value
// for determinism.
func EncodeSMSDeliver(originMSISDN, text string, scTimestamp [7]byte) []byte {
	// First octet: TP-MTI=0 (SMS-DELIVER), no MMS/RP/UDHI/SRI bits.
	out := []byte{0x00}
	out = append(out, EncodeAddress(originMSISDN)...) // TP-OA — §9.2.3.7.
	out = append(out, 0x00)                           // TP-PID — §9.2.3.9.

	if gsm7Representable(text) {
		septets, udl := gsm7Encode(text)
		out = append(out, 0x00) // TP-DCS: GSM 7-bit — TS 23.038 §4.
		out = append(out, scTimestamp[:]...)
		out = append(out, byte(udl)) // TP-UDL in septets.
		out = append(out, packSeptets(septets)...)
	} else {
		u16 := utf16.Encode([]rune(text))
		body := make([]byte, 0, len(u16)*2)
		for _, c := range u16 {
			body = append(body, byte(c>>8), byte(c))
		}
		out = append(out, 0x08) // TP-DCS: UCS2 — TS 23.038 §4.
		out = append(out, scTimestamp[:]...)
		out = append(out, byte(len(body))) // TP-UDL in octets for UCS2.
		out = append(out, body...)
	}
	return out
}

// gsm7Representable reports whether every rune of s is in the GSM 7-bit
// basic or extension alphabet (so SMS-DELIVER can use the compact
// encoding instead of UCS2).
func gsm7Representable(s string) bool {
	for _, r := range s {
		if _, ok := gsm7BasicRev[r]; ok {
			continue
		}
		if _, ok := gsm7ExtRev[r]; ok {
			continue
		}
		return false
	}
	return true
}

// EncodeRPDataNetToMS wraps a TPDU in an RP-DATA (net→MS) PDU
// (TS 24.011 §8.2): MTI=RP-DATA(net→MS), reference, RP-OA (the SC
// address), empty RP-DA, RP-User-Data = TPDU.
func EncodeRPDataNetToMS(reference byte, scAddress string, tpdu []byte) []byte {
	out := []byte{RPDataNetToMS, reference}
	// RP-OA — §8.2.5.1: length-prefixed TP-address (TON/NPI + BCD).
	oa := EncodeAddress(scAddress)
	out = append(out, byte(len(oa)))
	out = append(out, oa...)
	// RP-DA — §8.2.5.2: empty in the net→MS direction.
	out = append(out, 0x00)
	// RP-User-Data — §8.2.5.3: length + TPDU.
	out = append(out, byte(len(tpdu)))
	out = append(out, tpdu...)
	return out
}

// EncodeCPData wraps an RP-PDU in a CP-DATA (TS 24.011 §8.1): octet 1
// TI|PD(0x9), octet 2 CP-DATA, then the CP-User data IE (length + RP).
func EncodeCPData(ti byte, rpPDU []byte) []byte {
	out := []byte{(ti << 4) | 0x09, CPData, byte(len(rpPDU))}
	return append(out, rpPDU...)
}

// EncodeMTDeliver is the full MT stack: SMS-DELIVER → RP-DATA(net→MS)
// → CP-DATA, ready to hand to the AMF as the N1 NAS-SMS payload.
func EncodeMTDeliver(ti, rpRef byte, scAddress, originMSISDN, text string, scTimestamp [7]byte) []byte {
	tpdu := EncodeSMSDeliver(originMSISDN, text, scTimestamp)
	rp := EncodeRPDataNetToMS(rpRef, scAddress, tpdu)
	return EncodeCPData(ti, rp)
}

// EncodeSMSDeliverSegments builds the SMS-DELIVER TPDU(s) for text.
// When the payload fits one TPDU (≤160 GSM-7 septets / ≤140 UCS2
// octets, TS 23.040 §9.2.3.16) the result is a single TPDU
// byte-identical to EncodeSMSDeliver. Otherwise the text is split
// into concatenation segments per TS 23.040 §9.2.3.24.1 — each TPDU
// carries TP-UDHI (§9.2.3.23) and the 8-bit-reference concatenation
// UDH (IEI 0x00; concatRef constant across the segments) — holding
// ≤153 septets (GSM-7) or ≤67 characters (UCS2) of body. Only the
// alphabets EncodeSMSDeliver already emits are supported (GSM-7 /
// UCS2, chosen by content). Errors when the text needs more than 255
// parts (§9.2.3.24.1 octet 2 is a single octet).
func EncodeSMSDeliverSegments(originMSISDN, text string, scTimestamp [7]byte, concatRef byte) ([][]byte, error) {
	if gsm7Representable(text) {
		septets, udl := gsm7Encode(text)
		if udl <= singleGSM7Max {
			return [][]byte{EncodeSMSDeliver(originMSISDN, text, scTimestamp)}, nil
		}
		chunks := splitGSM7(septets)
		if len(chunks) > maxConcatParts {
			return nil, fmt.Errorf("nassms: text needs %d segments, max %d (TS 23.040 §9.2.3.24.1)", len(chunks), maxConcatParts)
		}
		out := make([][]byte, 0, len(chunks))
		for i, chunk := range chunks {
			udh := ConcatUDH8(concatRef, len(chunks), i+1)
			udhOctets := 1 + len(udh) // UDHL octet + content
			udhSeptets := (udhOctets*8 + 6) / 7
			fill := uint(udhSeptets*7 - udhOctets*8)
			tpdu := deliverHeader(originMSISDN, 0x00, scTimestamp)
			tpdu = append(tpdu, byte(udhSeptets+len(chunk))) // TP-UDL in septets incl. UDH
			tpdu = append(tpdu, byte(len(udh)))              // UDHL — TS 23.040 §9.2.3.24
			tpdu = append(tpdu, udh...)
			tpdu = append(tpdu, packSeptetsFill(chunk, fill)...)
			out = append(out, tpdu)
		}
		return out, nil
	}

	units := utf16.Encode([]rune(text))
	if len(units)*2 <= singleUCS2Bytes {
		return [][]byte{EncodeSMSDeliver(originMSISDN, text, scTimestamp)}, nil
	}
	chunks := splitUCS2(units)
	if len(chunks) > maxConcatParts {
		return nil, fmt.Errorf("nassms: text needs %d segments, max %d (TS 23.040 §9.2.3.24.1)", len(chunks), maxConcatParts)
	}
	out := make([][]byte, 0, len(chunks))
	for i, chunk := range chunks {
		udh := ConcatUDH8(concatRef, len(chunks), i+1)
		body := make([]byte, 0, len(chunk)*2)
		for _, c := range chunk {
			body = append(body, byte(c>>8), byte(c))
		}
		tpdu := deliverHeader(originMSISDN, 0x08, scTimestamp)
		tpdu = append(tpdu, byte(1+len(udh)+len(body))) // TP-UDL in octets incl. UDH
		tpdu = append(tpdu, byte(len(udh)))             // UDHL
		tpdu = append(tpdu, udh...)
		tpdu = append(tpdu, body...)
		out = append(out, tpdu)
	}
	return out, nil
}

// deliverHeader builds the fixed head of a UDH-bearing SMS-DELIVER
// TPDU (TS 23.040 §9.2.2.1): first octet TP-MTI=0 + TP-UDHI
// (§9.2.3.23), TP-OA, TP-PID, TP-DCS, TP-SCTS — everything up to
// (excluding) TP-UDL.
func deliverHeader(originMSISDN string, dcs byte, scTimestamp [7]byte) []byte {
	out := []byte{0x40} // TP-MTI=0 (SMS-DELIVER) | TP-UDHI.
	out = append(out, EncodeAddress(originMSISDN)...)
	out = append(out, 0x00) // TP-PID.
	out = append(out, dcs)  // TP-DCS — TS 23.038 §4.
	out = append(out, scTimestamp[:]...)
	return out
}

// EncodeMTDeliverSegments is EncodeMTDeliver for a payload that may
// exceed one TPDU: each SMS-DELIVER segment (see
// EncodeSMSDeliverSegments) is wrapped in its own RP-DATA / CP-DATA —
// MT concatenation is N independent short messages (TS 23.040
// §9.2.3.24.1: "A SC shall handle segments of a concatenated message
// like any other short message"). The RP-Message Reference increments
// per segment starting at rpRef (each RP transaction needs its own
// reference, TS 24.011 §8.2.3). A single-segment result is
// byte-identical to EncodeMTDeliver.
func EncodeMTDeliverSegments(ti, rpRef byte, scAddress, originMSISDN, text string, scTimestamp [7]byte, concatRef byte) ([][]byte, error) {
	tpdus, err := EncodeSMSDeliverSegments(originMSISDN, text, scTimestamp, concatRef)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(tpdus))
	for i, tpdu := range tpdus {
		rp := EncodeRPDataNetToMS(rpRef+byte(i), scAddress, tpdu)
		out = append(out, EncodeCPData(ti, rp))
	}
	return out, nil
}

// BuildRPAck builds an RP-ACK (net→MS) for a received MO RP-DATA
// (TS 24.011 §8.2.2 / §7.3.2): MTI=RP-ACK(net→MS) + the reference the
// MS used.
func BuildRPAck(reference byte) []byte {
	return []byte{RPAckNetToMS, reference}
}

// BuildCPAck builds a CP-ACK (TS 24.011 §8.1.3 / §7.2.1) acknowledging
// a received CP-DATA on transaction ti. No body.
func BuildCPAck(ti byte) []byte {
	return []byte{(ti << 4) | 0x09, CPAck}
}

// DecodeGSM7 unpacks numSeptets GSM 7-bit characters from packed
// octets into a string (TS 23.038 §6.1.2.1.1). Exported for callers
// that parse an SMS-DELIVER TP-User-Data body directly.
func DecodeGSM7(packed []byte, numSeptets int) string {
	return gsm7Decode(packed, numSeptets)
}
