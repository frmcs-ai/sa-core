// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nassms decodes the SMS-over-NAS relay stack the SMSF receives
// on the uplink path. SMS over NAS is a nested stack:
//
//	Payload Container (TS 24.501 §9.11.3.39, type=SMS)
//	└── CP-DATA / CP-ACK / CP-ERROR (TS 24.011 §8.1)
//	    └── RP-DATA / RP-ACK / RP-ERROR (TS 24.011 §8.2)
//	        └── SMS-SUBMIT TPDU (TS 23.040 §9.2.2.2)
//	            └── TP-User-Data (TS 23.040 §9.2.3.24, encoded per
//	                TS 23.038 §6.1.2 / §6.2)
//
// This package walks that stack inbound (MO, UE→SMSF). Every type and
// function carries the §clause it implements.
package nassms

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// CP-layer message types — TS 24.011 §8.1.3.
const (
	CPData  = 0x01
	CPAck   = 0x04
	CPError = 0x10
)

// RP-layer message-type indicators — TS 24.011 §8.2.2.
const (
	RPDataMSToNet  = 0x00
	RPDataNetToMS  = 0x01
	RPAckMSToNet   = 0x02
	RPAckNetToMS   = 0x03
	RPErrorMSToNet = 0x04
	RPErrorNetToMS = 0x05
)

// CPMessage is a parsed Connection-Management sublayer PDU
// (TS 24.011 §8.1).
type CPMessage struct {
	TI       byte   // Transaction Identifier — §8.1.2
	MsgType  byte   // CP-DATA / CP-ACK / CP-ERROR — §8.1.3
	UserData []byte // CP-User data IE — §8.1.4.1 (the RP-PDU)
	Cause    byte   // CP-Cause — §8.1.4.2 (CP-ERROR only)
}

// DecodeCP parses a CP-layer PDU per TS 24.011 §8.1. Octet 1 is
// TI(high nibble) | PD=0x9 ("SMS messages", TS 24.007 §11.2.3.1.1);
// octet 2 the message type (§8.1.3).
func DecodeCP(data []byte) (*CPMessage, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("CP PDU too short: %d bytes", len(data))
	}
	pdTI := data[0]
	if pdTI&0x0F != 0x09 {
		return nil, fmt.Errorf("CP: bad protocol discriminator 0x%X (want 0x9)", pdTI&0x0F)
	}
	msg := &CPMessage{TI: (pdTI >> 4) & 0x0F, MsgType: data[1]}
	switch msg.MsgType {
	case CPData:
		// CP-User data IE — TS 24.011 §8.1.4.1: length(1) + RP-PDU.
		if len(data) < 3 {
			return nil, fmt.Errorf("CP-DATA: missing CP-User data IE")
		}
		udLen := int(data[2])
		if len(data) < 3+udLen {
			return nil, fmt.Errorf("CP-DATA: CP-User data len %d exceeds remaining %d", udLen, len(data)-3)
		}
		msg.UserData = data[3 : 3+udLen]
	case CPAck:
		// No body — TS 24.011 §7.2.2.
	case CPError:
		// CP-Cause IE — TS 24.011 §8.1.4.2 (a single mandatory octet).
		if len(data) < 3 {
			return nil, fmt.Errorf("CP-ERROR: missing CP-Cause")
		}
		msg.Cause = data[2]
	default:
		return nil, fmt.Errorf("CP: unknown message type 0x%02X", msg.MsgType)
	}
	return msg, nil
}

// RPMessage is a parsed Relay-layer PDU (TS 24.011 §8.2).
type RPMessage struct {
	MTI       byte   // Message Type Indicator — §8.2.2
	Reference byte   // RP-Message Reference — §8.2.3
	OAAddr    string // RP-Originator Address — §8.2.5.1 (empty MS→Net)
	DAAddr    string // RP-Destination Address — §8.2.5.2 (empty Net→MS)
	UserData  []byte // RP-User data — §8.2.5.3 (the TPDU)
	Cause     byte   // RP-Cause — §8.2.5.4 (RP-ERROR only)
}

// DecodeRP parses an RP-layer PDU per TS 24.011 §8.2.
func DecodeRP(data []byte) (*RPMessage, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("RP PDU too short: %d bytes", len(data))
	}
	msg := &RPMessage{MTI: data[0], Reference: data[1]}
	switch msg.MTI {
	case RPDataMSToNet, RPDataNetToMS:
		off := 2
		// RP-OA — TS 24.011 §8.2.5.1.
		if off >= len(data) {
			return nil, fmt.Errorf("RP-DATA: truncated at RP-OA length")
		}
		oaLen := int(data[off])
		off++
		if off+oaLen > len(data) {
			return nil, fmt.Errorf("RP-DATA: RP-OA length %d exceeds buffer", oaLen)
		}
		if oaLen > 0 {
			msg.OAAddr = decodeRPAddress(data[off : off+oaLen])
		}
		off += oaLen
		// RP-DA — TS 24.011 §8.2.5.2.
		if off >= len(data) {
			return nil, fmt.Errorf("RP-DATA: truncated at RP-DA length")
		}
		daLen := int(data[off])
		off++
		if off+daLen > len(data) {
			return nil, fmt.Errorf("RP-DATA: RP-DA length %d exceeds buffer", daLen)
		}
		if daLen > 0 {
			msg.DAAddr = decodeRPAddress(data[off : off+daLen])
		}
		off += daLen
		// RP-User data — TS 24.011 §8.2.5.3.
		if off >= len(data) {
			return nil, fmt.Errorf("RP-DATA: truncated at RP-User-Data length")
		}
		udLen := int(data[off])
		off++
		if off+udLen > len(data) {
			return nil, fmt.Errorf("RP-DATA: RP-UD length %d exceeds buffer", udLen)
		}
		msg.UserData = data[off : off+udLen]
	case RPAckMSToNet, RPAckNetToMS:
		// Bare ACK; an optional Status-Report TPDU (§8.2.5.3) is not consumed.
	case RPErrorMSToNet, RPErrorNetToMS:
		if len(data) < 4 {
			return nil, fmt.Errorf("RP-ERROR: truncated")
		}
		// RP-Cause IE — TS 24.011 §8.2.5.4: length(1) + cause(1) [+ diag].
		causeLen := int(data[2])
		if causeLen >= 1 && 3+causeLen <= len(data) {
			msg.Cause = data[3] & 0x7F
		}
	default:
		return nil, fmt.Errorf("RP: unknown MTI 0x%02X", msg.MTI)
	}
	return msg, nil
}

// decodeRPAddress decodes the contents of an RP address element (after
// the length octet is stripped) per TS 24.011 §8.2.5.1: octet 1 is
// type-of-number/NPI, octets 2.. are BCD digits.
func decodeRPAddress(contents []byte) string {
	if len(contents) == 0 {
		return ""
	}
	toa := contents[0]
	var digits []byte
	for _, b := range contents[1:] {
		if lo := b & 0x0F; lo <= 9 {
			digits = append(digits, '0'+lo)
		}
		if hi := (b >> 4) & 0x0F; hi <= 9 {
			digits = append(digits, '0'+hi)
		}
	}
	out := string(digits)
	if (toa>>4)&0x07 == 0x01 { // TON=International — TS 24.008 §10.5.4.7.
		out = "+" + out
	}
	return out
}

// DecodeAddress decodes a TP address field (TP-DA/TP-OA) per TS 23.040
// §9.1.2.5: length in digits + type-of-address + BCD. Returns the
// MSISDN and the number of octets consumed.
func DecodeAddress(data []byte, offset int) (string, int) {
	if offset+2 > len(data) {
		return "", 0
	}
	addrLen := int(data[offset])
	toa := data[offset+1]
	numBCD := (addrLen + 1) / 2
	if offset+2+numBCD > len(data) {
		return "", 0
	}
	var digits []byte
	for _, b := range data[offset+2 : offset+2+numBCD] {
		if lo := b & 0x0F; lo <= 9 {
			digits = append(digits, '0'+lo)
		}
		if hi := (b >> 4) & 0x0F; hi <= 9 {
			digits = append(digits, '0'+hi)
		}
	}
	if addrLen > len(digits) {
		addrLen = len(digits)
	}
	msisdn := string(digits[:addrLen])
	if (toa & 0x70) == 0x10 { // TON=International.
		msisdn = "+" + msisdn
	}
	return msisdn, 2 + numBCD
}

// SMSSubmitTPDU is a decoded SMS-SUBMIT TPDU (TS 23.040 §9.2.2.2) —
// the MO direction (MS→SC).
type SMSSubmitTPDU struct {
	UDHI      bool   // TP-UDHI — §9.2.3.23
	VPF       byte   // TP-Validity-Period-Format — §9.2.3.3
	Reference byte   // TP-Message-Reference — §9.2.3.6
	DAMSISDN  string // TP-Destination-Address — §9.2.3.8
	PID       byte   // TP-Protocol-Identifier — §9.2.3.9
	DCS       byte   // TP-Data-Coding-Scheme — §9.2.3.10
	UDL       int    // TP-User-Data-Length — §9.2.3.16
	UDH       []byte // TP-User-Data-Header — §9.2.3.24 (if UDHI)
	UD        []byte // TP-User-Data body — §9.2.3.24
	Encoding  string // gsm7 | 8bit | ucs2 — from DCS per TS 23.038 §4
}

// DecodeSMSSubmit parses an SMS-SUBMIT TPDU per TS 23.040 §9.2.2.2.
func DecodeSMSSubmit(data []byte) (*SMSSubmitTPDU, error) {
	if len(data) < 7 {
		return nil, fmt.Errorf("SMS-SUBMIT too short: %d bytes", len(data))
	}
	off := 0
	first := data[off]
	off++
	if first&0x03 != 0x01 { // TP-MTI — TS 23.040 §9.2.3.1.
		return nil, fmt.Errorf("SMS-SUBMIT: TP-MTI=%d (want 1)", first&0x03)
	}
	msg := &SMSSubmitTPDU{UDHI: first&0x40 != 0, VPF: (first >> 3) & 0x03}
	msg.Reference = data[off]
	off++
	da, daBytes := DecodeAddress(data, off) // TP-DA — §9.2.3.8.
	if daBytes == 0 {
		return nil, fmt.Errorf("SMS-SUBMIT: malformed TP-DA")
	}
	msg.DAMSISDN = da
	off += daBytes
	if off+2 > len(data) {
		return nil, fmt.Errorf("SMS-SUBMIT: truncated at TP-PID/TP-DCS")
	}
	msg.PID = data[off]
	off++
	msg.DCS = data[off]
	off++
	// TP-VP length depends on TP-VPF — TS 23.040 §9.2.3.12.
	switch msg.VPF {
	case 0x02: // relative — 1 octet.
		off++
	case 0x01, 0x03: // enhanced / absolute — 7 octets.
		off += 7
	}
	if off >= len(data) {
		return nil, fmt.Errorf("SMS-SUBMIT: truncated at TP-UDL")
	}
	msg.UDL = int(data[off])
	off++
	// TP-DCS → encoding — TS 23.038 §4.
	switch (msg.DCS >> 2) & 0x03 {
	case 0x00:
		msg.Encoding = "gsm7"
	case 0x02:
		msg.Encoding = "ucs2"
	default:
		msg.Encoding = "8bit"
	}
	if off > len(data) {
		return nil, fmt.Errorf("SMS-SUBMIT: truncated at TP-UD")
	}
	udBody := data[off:]
	if msg.UDHI && len(udBody) > 0 {
		udhl := int(udBody[0]) // TP-UDH — §9.2.3.24.
		if 1+udhl > len(udBody) {
			return nil, fmt.Errorf("SMS-SUBMIT: TP-UDH length %d exceeds remainder", udhl)
		}
		msg.UDH = udBody[1 : 1+udhl]
		msg.UD = udBody[1+udhl:]
	} else {
		msg.UD = udBody
	}
	return msg, nil
}

// DecodeUserData turns a TP-UD body into a string per TS 23.040
// §9.2.3.24 + TS 23.038 §6.1.2 (GSM 7-bit) / §6.2.3 (UCS2).
func DecodeUserData(encoding string, udl int, udh, udBody []byte) (string, error) {
	switch encoding {
	case "gsm7":
		bodySeptets := udl
		startBit := 0
		if len(udh) > 0 {
			udhOctets := 1 + len(udh)
			udhSeptetLen := (udhOctets*8 + 6) / 7
			if bodySeptets = udl - udhSeptetLen; bodySeptets < 0 {
				bodySeptets = 0
			}
			// Fill bits: the body septets start on a septet boundary
			// after the UDH (TS 23.040 §9.2.3.24 figure 9.2.3.24 (a) —
			// "Fill bits" pad the header to a septet boundary), so the
			// first bodySeptets septets of udBody begin startBit bits in.
			startBit = udhSeptetLen*7 - udhOctets*8
		}
		return gsm7DecodeFrom(udBody, bodySeptets, startBit), nil
	case "ucs2":
		if udl > len(udBody) {
			udl = len(udBody)
		}
		if udl%2 != 0 { // §6.2.3 mandates an even byte count.
			udl--
		}
		u16 := make([]uint16, udl/2)
		for i := 0; i < udl/2; i++ {
			u16[i] = binary.BigEndian.Uint16(udBody[2*i : 2*i+2])
		}
		return string(utf16.Decode(u16)), nil
	case "8bit":
		runes := make([]rune, len(udBody))
		for i, b := range udBody {
			runes[i] = rune(b)
		}
		return string(runes), nil
	}
	return "", fmt.Errorf("DecodeUserData: unknown encoding %q", encoding)
}

// GSM 7-bit default alphabet — TS 23.038 §6.2.1 Table.
var gsm7Basic = []rune(
	"@£$¥èéùìòÇ\nØø\rÅå" +
		"Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ" +
		" !\"#¤%&'()*+,-./0123456789:;<=>?" +
		"¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§" +
		"¿abcdefghijklmnopqrstuvwxyzäöñüà")

// GSM 7-bit extension table — TS 23.038 §6.2.1.1.
var gsm7Ext = map[byte]rune{
	0x0A: '\x0c', 0x14: '^', 0x28: '{', 0x29: '}', 0x2F: '\\',
	0x3C: '[', 0x3D: '~', 0x3E: ']', 0x40: '|', 0x65: '€',
}

// gsm7Decode unpacks packed septets and maps them to runes via the
// default + extension alphabets (TS 23.038 §6.1.2.1.1 / §6.2.1).
func gsm7Decode(data []byte, numSeptets int) string {
	return gsm7DecodeFrom(data, numSeptets, 0)
}

// gsm7DecodeFrom is gsm7Decode starting startBit fill bits into data
// (the UDH-present case — TS 23.040 §9.2.3.24).
func gsm7DecodeFrom(data []byte, numSeptets, startBit int) string {
	septets := unpackSeptetsFrom(data, numSeptets, startBit)
	var chars []rune
	for i := 0; i < len(septets); {
		if septets[i] == 0x1B && i+1 < len(septets) {
			if c, ok := gsm7Ext[septets[i+1]]; ok {
				chars = append(chars, c)
			} else {
				chars = append(chars, '?')
			}
			i += 2
			continue
		}
		if int(septets[i]) < len(gsm7Basic) {
			chars = append(chars, gsm7Basic[septets[i]])
		} else {
			chars = append(chars, '?')
		}
		i++
	}
	return string(chars)
}

// unpackSeptets unpacks numSeptets 7-bit characters from packed octets
// (TS 23.038 §6.1.2.1.1).
func unpackSeptets(data []byte, numSeptets int) []byte {
	return unpackSeptetsFrom(data, numSeptets, 0)
}

// unpackSeptetsFrom is unpackSeptets with an initial bit offset (the
// fill bits preceding the first septet when a UDH is present —
// TS 23.040 §9.2.3.24).
func unpackSeptetsFrom(data []byte, numSeptets, startBit int) []byte {
	var septets []byte
	for bitOffset := startBit; len(septets) < numSeptets; bitOffset += 7 {
		byteIdx := bitOffset / 8
		bitIdx := bitOffset % 8
		if byteIdx >= len(data) {
			break
		}
		val := uint16(data[byteIdx])
		if byteIdx+1 < len(data) {
			val |= uint16(data[byteIdx+1]) << 8
		}
		septets = append(septets, byte((val>>uint(bitIdx))&0x7F))
	}
	return septets
}

// DecodeUplink walks the MO relay stack the SMSF receives — RP-DATA →
// SMS-SUBMIT → TP-User-Data — and returns the destination MSISDN and
// the decoded message text. The CP layer (TS 24.011 §8.1) is terminated
// at the AMF, so the SMSF's uplink payload is the RP-DATA (§8.2); pass a
// CP-DATA PDU through [DecodeCP] first if the CP layer is still present.
func DecodeUplink(rpPDU []byte) (dest, text string, err error) {
	dest, text, _, err = DecodeUplinkWithRef(rpPDU)
	return dest, text, err
}

// DecodeUplinkWithRef is DecodeUplink plus the RP-Message-Reference
// (TS 24.011 §8.2.3) the MS used, so the SMSF can address the RP-ACK
// (§7.3.2) back at the same transaction.
func DecodeUplinkWithRef(rpPDU []byte) (dest, text string, rpRef byte, err error) {
	up, err := DecodeUplinkMessage(rpPDU)
	if err != nil {
		if up != nil {
			return up.Dest, "", up.RPRef, err
		}
		return "", "", 0, err
	}
	return up.Dest, up.Text, up.RPRef, nil
}

// UplinkMessage is the fully-decoded MO relay result: destination,
// text, the RP-Message-Reference for the RP-ACK, and — when the
// TP-UDHI bit announced a TP-User-Data-Header carrying a
// concatenation IE (TS 23.040 §9.2.3.24.1 / §9.2.3.24.8) — the
// segment coordinates for reassembly.
type UplinkMessage struct {
	Dest   string      // TP-DA MSISDN
	Text   string      // decoded TP-UD body of this TPDU (one segment when Concat != nil)
	RPRef  byte        // RP-Message Reference — TS 24.011 §8.2.3
	Concat *ConcatInfo // nil for an ordinary single-part short message
}

// DecodeUplinkMessage walks the MO relay stack like DecodeUplink and
// additionally surfaces the concatenation IE of a multi-part segment.
// On a TPDU-level decode error the returned message still carries the
// RP reference (so the caller could RP-ERROR the right transaction).
func DecodeUplinkMessage(rpPDU []byte) (*UplinkMessage, error) {
	rp, err := DecodeRP(rpPDU)
	if err != nil {
		return nil, err
	}
	if rp.MTI != RPDataMSToNet {
		return nil, fmt.Errorf("uplink RP message is not MO RP-DATA (0x%02X)", rp.MTI)
	}
	up := &UplinkMessage{RPRef: rp.Reference}
	tpdu, err := DecodeSMSSubmit(rp.UserData)
	if err != nil {
		return up, err
	}
	up.Dest = tpdu.DAMSISDN
	up.Text, err = DecodeUserData(tpdu.Encoding, tpdu.UDL, tpdu.UDH, tpdu.UD)
	if err != nil {
		return up, err
	}
	if tpdu.UDHI {
		up.Concat = ParseConcat(tpdu.UDH)
	}
	return up, nil
}
