// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package eapaka is the EAP-AKA' packet + attribute codec (RFC 9048,
// which uses the EAP framing of RFC 3748 and the AKA attribute set of
// RFC 4187 with SHA-256). The AUSF builds EAP-Request/AKA'-Challenge
// and validates EAP-Response/AKA'-Challenge; AT_MAC is computed by
// mmt_crypto.EAPAKAPrimeMAC over the packet with the MAC field zeroed.
package eapaka

import (
	"encoding/binary"
	"fmt"
)

// EAP codes — RFC 3748 §4.
const (
	CodeRequest  = 1
	CodeResponse = 2
	CodeSuccess  = 3
	CodeFailure  = 4
)

// EAP method Type — RFC 9048 §1: EAP-AKA' is 0x32 (50).
const TypeAKAPrime = 50

// EAP-AKA subtypes — RFC 4187 §11 (shared by EAP-AKA').
const (
	SubtypeChallenge            = 1
	SubtypeAuthenticationReject = 2
	SubtypeSynchronizationFail  = 4
	SubtypeClientError          = 14
)

// Attribute type codes — IANA EAP-AKA registry (RFC 4187 §11) +
// RFC 9048 §3.1/§3.2 for the AKA' additions.
const (
	AtRAND     = 1
	AtAUTN     = 2
	AtRES      = 3
	AtAUTS     = 4
	AtMAC      = 11
	AtKDFInput = 23 // RFC 9048 §3.1
	AtKDF      = 24 // RFC 9048 §3.2
)

// KDFDefault is the single defined key-derivation function for
// EAP-AKA' (RFC 9048 §3.2 — value 1).
const KDFDefault = 1

// Attr is one decoded EAP-AKA attribute (RFC 4187 §8.1): a Type +
// its value bytes (with the 2-byte reserved/length prefix already
// interpreted where relevant).
type Attr struct {
	Type  byte
	Value []byte // attribute-specific payload (see helpers)
}

// Packet is a decoded EAP-AKA' packet (RFC 3748 §4 header + AKA
// subtype + attributes).
type Packet struct {
	Code       byte
	Identifier byte
	Subtype    byte
	Attrs      []Attr
}

// attr returns the first attribute of the given type, or nil.
func (p *Packet) attr(t byte) *Attr {
	for i := range p.Attrs {
		if p.Attrs[i].Type == t {
			return &p.Attrs[i]
		}
	}
	return nil
}

// RES returns the AT_RES value (the actual RES bytes, RFC 4187
// §10.8 — the 2-octet length prefix in bits is stripped).
func (p *Packet) RES() []byte {
	a := p.attr(AtRES)
	if a == nil || len(a.Value) < 2 {
		return nil
	}
	bitLen := int(binary.BigEndian.Uint16(a.Value[:2]))
	body := a.Value[2:]
	n := (bitLen + 7) / 8
	if n > len(body) {
		n = len(body)
	}
	return body[:n]
}

// MAC returns the AT_MAC value (16 octets), or nil.
func (p *Packet) MAC() []byte {
	a := p.attr(AtMAC)
	if a == nil || len(a.Value) < 18 {
		return nil
	}
	return a.Value[2:18] // skip the 2 reserved octets.
}

// Decode parses an EAP-AKA' packet (RFC 3748 §4 header + AKA body).
func Decode(data []byte) (*Packet, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("eapaka: packet too short: %d", len(data))
	}
	code := data[0]
	id := data[1]
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if length > len(data) {
		return nil, fmt.Errorf("eapaka: length %d exceeds buffer %d", length, len(data))
	}
	if data[4] != TypeAKAPrime {
		return nil, fmt.Errorf("eapaka: type %d is not EAP-AKA' (50)", data[4])
	}
	pkt := &Packet{Code: code, Identifier: id, Subtype: data[5]}
	// data[6..7] reserved. Attributes start at offset 8.
	off := 8
	for off+2 <= length {
		atype := data[off]
		alen := int(data[off+1]) * 4 // length in 4-octet units — RFC 4187 §8.1.
		if alen == 0 || off+alen > length {
			return nil, fmt.Errorf("eapaka: bad attribute length at offset %d", off)
		}
		pkt.Attrs = append(pkt.Attrs, Attr{Type: atype, Value: append([]byte(nil), data[off+2:off+alen]...)})
		off += alen
	}
	return pkt, nil
}

// MACValueOffset returns the byte offset of the AT_MAC 16-octet value
// field within a full EAP-AKA' packet (after the attribute's 2-octet
// header + 2 reserved octets), or -1 if AT_MAC is absent. Used to
// zero the field before recomputing AT_MAC (RFC 9048 §3.4.2).
func MACValueOffset(packet []byte) int {
	if len(packet) < 8 {
		return -1
	}
	off := 8 // EAP(4) + Type(1) + Subtype(1) + reserved(2).
	for off+2 <= len(packet) {
		atype := packet[off]
		alen := int(packet[off+1]) * 4
		if alen == 0 || off+alen > len(packet) {
			return -1
		}
		if atype == AtMAC {
			return off + 4
		}
		off += alen
	}
	return -1
}

// builder accumulates attributes for an EAP-Request.
type builder struct {
	code, id, subtype byte
	attrs             []byte
}

// NewRequest starts an EAP-Request/AKA' packet build.
func NewRequest(id, subtype byte) *builder {
	return &builder{code: CodeRequest, id: id, subtype: subtype}
}

// NewResponse starts an EAP-Response/AKA' packet build (peer side —
// used by conformance tests to exercise the AUSF validator).
func NewResponse(id, subtype byte) *builder {
	return &builder{code: CodeResponse, id: id, subtype: subtype}
}

// AddRES adds AT_RES (RFC 4187 §10.8): the 2-octet RES bit-length
// prefix followed by the RES bytes, padded.
func (b *builder) AddRES(resWithPrefix []byte) *builder { b.addAttr(AtRES, resWithPrefix); return b }

// addAttr appends one attribute, padding the value to a 4-octet
// boundary (RFC 4187 §8.1: Length is in multiples of 4 octets,
// including the 2-octet Type/Length header).
func (b *builder) addAttr(atype byte, value []byte) {
	total := 2 + len(value)
	pad := (4 - total%4) % 4
	b.attrs = append(b.attrs, atype, byte((total+pad)/4))
	b.attrs = append(b.attrs, value...)
	for i := 0; i < pad; i++ {
		b.attrs = append(b.attrs, 0)
	}
}

// AddRAND / AddAUTN carry the 16-octet AKA values with the standard
// 2-octet reserved prefix (RFC 4187 §10.6/§10.7).
func (b *builder) AddRAND(rand []byte) *builder {
	b.addAttr(AtRAND, append([]byte{0, 0}, rand...))
	return b
}
func (b *builder) AddAUTN(autn []byte) *builder {
	b.addAttr(AtAUTN, append([]byte{0, 0}, autn...))
	return b
}

// AddKDF adds AT_KDF (RFC 9048 §3.2) advertising the default KDF.
func (b *builder) AddKDF(kdf uint16) *builder {
	v := make([]byte, 2)
	binary.BigEndian.PutUint16(v, kdf)
	b.addAttr(AtKDF, v)
	return b
}

// AddKDFInput adds AT_KDF_INPUT (RFC 9048 §3.1): 2-octet actual
// network-name length + the network name, padded.
func (b *builder) AddKDFInput(networkName string) *builder {
	nn := []byte(networkName)
	v := make([]byte, 2, 2+len(nn))
	binary.BigEndian.PutUint16(v, uint16(len(nn)))
	v = append(v, nn...)
	b.addAttr(AtKDFInput, v)
	return b
}

// AddMACPlaceholder adds AT_MAC with a zeroed 16-octet value; the
// caller computes the real MAC over the finished packet and patches
// it in via Finish.
func (b *builder) AddMACPlaceholder() *builder {
	b.addAttr(AtMAC, make([]byte, 2+16)) // 2 reserved + 16 MAC octets.
	return b
}

// macOffset locates the AT_MAC value field (the 16 octets after its
// 2-octet header + 2 reserved octets) inside the assembled packet,
// or -1 if absent.
func (b *builder) macValueOffset(header int) int {
	off := 0
	for off+2 <= len(b.attrs) {
		atype := b.attrs[off]
		alen := int(b.attrs[off+1]) * 4
		if alen == 0 {
			return -1
		}
		if atype == AtMAC {
			return header + off + 4 // skip attr header (2) + reserved (2).
		}
		off += alen
	}
	return -1
}

// Assemble returns the finished EAP packet plus the byte offset of the
// AT_MAC value field (or -1). The MAC field is left zeroed so the
// caller can compute EAPAKAPrimeMAC over these exact bytes and patch
// the result in place.
func (b *builder) Assemble() (packet []byte, macOff int) {
	const header = 8 // EAP(4) + Type(1) + Subtype(1) + reserved(2).
	total := header + len(b.attrs)
	out := make([]byte, 0, total)
	out = append(out, b.code, b.id, 0, 0, TypeAKAPrime, b.subtype, 0, 0)
	out = append(out, b.attrs...)
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	return out, b.macValueOffset(header)
}
