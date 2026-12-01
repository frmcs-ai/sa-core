// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// EAP packet framing (RFC 3748 §4) and the MD5-Challenge method
// (RFC 3748 §5.4) — used by the reference DN-AAA server in this
// package and by tests emulating the UE's EAP peer.
//
// The SMF itself never calls into this file: per TS 33.501 §11.1.1
// the SMF is the EAP Authenticator operating in pass-through mode —
// it relays the EAP payloads between the UE (NAS EAP message IE,
// TS 24.501 §9.11.2.2) and the DN-AAA server without interpreting
// the method bytes.
package dnaaa

import (
	"crypto/md5"
	"encoding/binary"
	"fmt"
)

// EAP codes — RFC 3748 §4.
const (
	CodeRequest  uint8 = 1
	CodeResponse uint8 = 2
	CodeSuccess  uint8 = 3
	CodeFailure  uint8 = 4
)

// EAP method types — RFC 3748 §5 (initial Type space).
const (
	TypeIdentity     uint8 = 1
	TypeNak          uint8 = 3
	TypeMD5Challenge uint8 = 4
)

// Packet is a decoded EAP packet (RFC 3748 §4.1). Success/Failure
// packets (§4.2) carry no Type/Type-Data — Type is meaningless for
// Code 3/4 and TypeData is nil.
type Packet struct {
	Code       uint8
	Identifier uint8
	Type       uint8
	TypeData   []byte
}

// Encode renders the packet: Code (1) | Identifier (1) | Length (2,
// covering the whole packet) | Type (1) | Type-Data — per RFC 3748
// §4.1; Success/Failure are exactly 4 octets (§4.2).
func (p *Packet) Encode() []byte {
	if p.Code == CodeSuccess || p.Code == CodeFailure {
		return []byte{p.Code, p.Identifier, 0, 4}
	}
	length := 5 + len(p.TypeData)
	out := make([]byte, length)
	out[0], out[1] = p.Code, p.Identifier
	binary.BigEndian.PutUint16(out[2:4], uint16(length))
	out[4] = p.Type
	copy(out[5:], p.TypeData)
	return out
}

// Decode parses an EAP packet (RFC 3748 §4.1/§4.2). The Length field
// must cover at least the 4-octet header and not exceed the buffer.
func Decode(raw []byte) (*Packet, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("eap: packet too short (%d bytes)", len(raw))
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < 4 || length > len(raw) {
		return nil, fmt.Errorf("eap: bad length %d (buffer %d)", length, len(raw))
	}
	p := &Packet{Code: raw[0], Identifier: raw[1]}
	switch p.Code {
	case CodeSuccess, CodeFailure:
		// §4.2: no further fields.
		return p, nil
	case CodeRequest, CodeResponse:
		if length < 5 {
			return nil, fmt.Errorf("eap: request/response without Type field")
		}
		p.Type = raw[4]
		p.TypeData = append([]byte(nil), raw[5:length]...)
		return p, nil
	default:
		return nil, fmt.Errorf("eap: unknown code %d", p.Code)
	}
}

// Success renders an EAP-Success packet (RFC 3748 §4.2) with the
// Identifier of the last round.
func Success(identifier uint8) []byte {
	return (&Packet{Code: CodeSuccess, Identifier: identifier}).Encode()
}

// Failure renders an EAP-Failure packet (RFC 3748 §4.2).
func Failure(identifier uint8) []byte {
	return (&Packet{Code: CodeFailure, Identifier: identifier}).Encode()
}

// MD5ChallengeRequest renders an EAP-Request/MD5-Challenge packet.
// Type-Data per RFC 3748 §5.4: Value-Size (1) | Value (the challenge)
// | Name (the server's identity hint, optional).
func MD5ChallengeRequest(identifier uint8, challenge []byte, name string) []byte {
	td := make([]byte, 0, 1+len(challenge)+len(name))
	td = append(td, uint8(len(challenge)))
	td = append(td, challenge...)
	td = append(td, name...)
	return (&Packet{Code: CodeRequest, Identifier: identifier, Type: TypeMD5Challenge, TypeData: td}).Encode()
}

// MD5ChallengeResponse renders the matching EAP-Response, computing
// the response Value with MD5ChallengeValue.
func MD5ChallengeResponse(identifier uint8, secret string, challenge []byte, name string) []byte {
	val := MD5ChallengeValue(identifier, secret, challenge)
	td := make([]byte, 0, 1+len(val)+len(name))
	td = append(td, uint8(len(val)))
	td = append(td, val...)
	td = append(td, name...)
	return (&Packet{Code: CodeResponse, Identifier: identifier, Type: TypeMD5Challenge, TypeData: td}).Encode()
}

// MD5ChallengeValue computes the MD5-Challenge response Value.
// RFC 3748 §5.4 defines the method as "analogous to the PPP CHAP
// protocol [RFC1994] (with MD5 as the specified algorithm)": the
// Value is MD5(Identifier || shared-secret || challenge).
func MD5ChallengeValue(identifier uint8, secret string, challenge []byte) []byte {
	h := md5.New()
	h.Write([]byte{identifier})
	h.Write([]byte(secret))
	h.Write(challenge)
	return h.Sum(nil)
}

// ParseMD5TypeData splits an MD5-Challenge Type-Data field into
// Value and Name (RFC 3748 §5.4).
func ParseMD5TypeData(td []byte) (value []byte, name string, err error) {
	if len(td) < 1 {
		return nil, "", fmt.Errorf("eap: empty MD5-Challenge type-data")
	}
	vs := int(td[0])
	if 1+vs > len(td) {
		return nil, "", fmt.Errorf("eap: MD5-Challenge value-size %d exceeds type-data %d", vs, len(td))
	}
	return td[1 : 1+vs], string(td[1+vs:]), nil
}
