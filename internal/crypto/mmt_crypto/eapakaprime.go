// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// EAP-AKA' key derivation (RFC 9048 + TS 33.402 Annex A / TS 33.501
// Annex F). Verified against RFC 9048 Appendix D test vectors.
package mmt_crypto

import (
	"crypto/hmac"
	"crypto/sha256"
)

// DeriveCKPrimeIKPrime derives the transformed keys CK', IK' from
// (CK, IK), the access-network name, and SQN⊕AK, per TS 33.402
// clause A.2 (FC=0x20; for 5G the network name is the serving-network
// name, TS 33.501 Annex F). sqnXorAK is the first 6 octets of AUTN.
// Returns (CK', IK'), each 16 octets.
func DeriveCKPrimeIKPrime(ck, ik []byte, networkName string, sqnXorAK []byte) (ckPrime, ikPrime []byte, err error) {
	if len(ck) != 16 || len(ik) != 16 || networkName == "" || len(sqnXorAK) != 6 {
		return nil, nil, ErrInvalidArg
	}
	p0 := []byte(networkName)
	s := []byte{0x20} // FC = 0x20 (TS 33.402 §A.2).
	s = append(s, p0...)
	s = append(s, be16(uint16(len(p0)))...)
	s = append(s, sqnXorAK...)
	s = append(s, be16(6)...)
	out := KDF(concat(ck, ik), s) // 32 octets = CK' || IK'.
	return out[:16], out[16:], nil
}

// EAPAKAPrimeKeys is the key material derived from an EAP-AKA' full
// authentication (RFC 9048 §3.3).
type EAPAKAPrimeKeys struct {
	KEncr []byte // K_encr — 16 octets (MK[0..127])
	KAut  []byte // K_aut  — 32 octets (MK[128..383])
	KRe   []byte // K_re   — 32 octets (MK[384..639])
	MSK   []byte // MSK    — 64 octets (MK[640..1151])
	EMSK  []byte // EMSK   — 64 octets (MK[1152..1663])
}

// DeriveEAPAKAPrimeKeys computes the EAP-AKA' key hierarchy
// (RFC 9048 §3.3): MK = PRF'(IK'||CK', "EAP-AKA'"||Identity), split
// into K_encr / K_aut / K_re / MSK / EMSK. identity is the peer
// identity used in the run (RFC 4187 §7).
func DeriveEAPAKAPrimeKeys(ckPrime, ikPrime []byte, identity string) (*EAPAKAPrimeKeys, error) {
	if len(ckPrime) != 16 || len(ikPrime) != 16 {
		return nil, ErrInvalidArg
	}
	key := concat(ikPrime, ckPrime) // PRF' key is IK'||CK'.
	s := append([]byte("EAP-AKA'"), []byte(identity)...)
	mk := prfPrime(key, s, 208) // 1664 bits = 208 octets.
	return &EAPAKAPrimeKeys{
		KEncr: mk[0:16],
		KAut:  mk[16:48],
		KRe:   mk[48:80],
		MSK:   mk[80:144],
		EMSK:  mk[144:208],
	}, nil
}

// prfPrime is the RFC 9048 §3.4.1 PRF' construction:
//
//	PRF'(K,S) = T1 | T2 | T3 | ...
//	  T1 = HMAC-SHA-256(K, S | 0x01)
//	  Tn = HMAC-SHA-256(K, T(n-1) | S | n)
//
// producing at least n octets.
func prfPrime(key, s []byte, n int) []byte {
	var out []byte
	var prev []byte
	for i := byte(1); len(out) < n; i++ {
		h := hmac.New(sha256.New, key)
		h.Write(prev)
		h.Write(s)
		h.Write([]byte{i})
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

// EAPAKAPrimeMAC computes AT_MAC (RFC 9048 §3.4.2): HMAC-SHA-256 over
// the entire EAP packet (with the AT_MAC value field zeroed), keyed
// by K_aut, truncated to the leftmost 16 octets.
func EAPAKAPrimeMAC(kAut, eapPacketWithZeroedMAC []byte) []byte {
	h := hmac.New(sha256.New, kAut)
	h.Write(eapPacketWithZeroedMAC)
	full := h.Sum(nil)
	return full[:16]
}
