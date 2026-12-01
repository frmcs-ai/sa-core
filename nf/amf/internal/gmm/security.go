// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"errors"
	"fmt"

	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
)

// NAS Security Header Types (TS 24.501 §9.3 / §9.1.1).
const (
	// SHTPlain — the NAS message is not security-protected. Octet 1
	// of a plain NAS PDU is the EPD; there is no SHT octet.
	SHTPlain = 0

	// SHTIntegrityOnly — MAC + SQN prefix, payload in the clear.
	// Used post-SMC only when ciphering is NIA0.
	SHTIntegrityOnly = 1

	// SHTIntegrityCiphered — MAC + SQN prefix, payload ciphered.
	// Default after SMC succeeds.
	SHTIntegrityCiphered = 2

	// SHTIntegrityNewContext — Sec Mode Command from AMF. MAC over
	// the inner (plain) Sec Mode Command using the freshly-derived
	// KNASint; UE derives the same keys before validating.
	SHTIntegrityNewContext = 3

	// SHTIntegrityCipheredNewContext — Sec Mode Complete from UE.
	// First message under the new context, both integrity-protected
	// and ciphered.
	SHTIntegrityCipheredNewContext = 4
)

// NAS algorithm identifiers (TS 24.501 §9.11.3.34 Table 9.11.3.34.2).
// Numeric values are 4-bit: high nibble of the selected-algorithms
// IE = enc, low nibble = int.
const (
	AlgIDNEA0 uint8 = 0
	AlgIDNIA0 uint8 = 0
	AlgIDNEA1 uint8 = 1
	AlgIDNIA1 uint8 = 1
	AlgIDNEA2 uint8 = 2
	AlgIDNIA2 uint8 = 2
)

// NASBearer for 3GPP access is 1 (TS 33.501 §6.4.4).
const nasBearer = 1

// NAS direction codes for MAC computation.
const (
	DirDownlink = 1 // AMF → UE
	DirUplink   = 0 // UE → AMF
)

// SecurityContext carries the per-UE NAS security state that has to
// survive pod death — i.e. that lives in UDSF as part of UECtx.
// Keys are persisted alongside the algorithm IDs so the value pair
// is self-describing.
type SecurityContext struct {
	// KNASint is the 16-byte NAS integrity key (TS 33.501 §A.8 with
	// algType=2). Derived from KAMF + selected NIA algorithm.
	KNASint []byte
	// KNASenc is the 16-byte NAS encryption key.
	KNASenc []byte
	// IntAlgID is the selected NIA algorithm (NIA0=0, NIA2=2, ...).
	IntAlgID uint8
	// EncAlgID is the selected NEA algorithm.
	EncAlgID uint8
	// ULCount is the next-expected UL NAS COUNT for MAC verification
	// (TS 33.501 §6.4.3.1).
	ULCount uint32
	// DLCount is the next-to-use DL NAS COUNT for outgoing MAC.
	DLCount uint32
}

// DeriveNASKeys computes KNASint + KNASenc from KAMF + selected
// algorithm IDs using TS 33.501 §A.8 (ConvA8 truncates to the low 16
// octets of the 32-byte HMAC-SHA-256 output).
func DeriveNASKeys(kamf []byte, intAlg, encAlg uint8) (knasInt, knasEnc []byte, err error) {
	intOut, err := mmt_crypto.ConvA8(kamf, mmt_crypto.AlgTypeNASInt, intAlg)
	if err != nil {
		return nil, nil, fmt.Errorf("DeriveNASKeys: int: %w", err)
	}
	encOut, err := mmt_crypto.ConvA8(kamf, mmt_crypto.AlgTypeNASEnc, encAlg)
	if err != nil {
		return nil, nil, fmt.Errorf("DeriveNASKeys: enc: %w", err)
	}
	// ConvA8 returns 32 bytes; the algorithm-specific key is the LOW 16.
	return intOut[16:], encOut[16:], nil
}

// WrapDownlinkSecure wraps a plain NAS PDU in a security envelope
// for transmission to the UE. SHT MUST be one of
// SHTIntegrityOnly / SHTIntegrityCiphered /
// SHTIntegrityNewContext / SHTIntegrityCipheredNewContext. count is
// the full 32-bit NAS COUNT; only the low 8 bits land on the wire as
// the sequence number, but the MAC computation uses all 32.
//
// On return: 7-byte security header + (ciphered or plain) inner NAS.
func WrapDownlinkSecure(sec *SecurityContext, sht uint8, plainNAS []byte) ([]byte, error) {
	if sec == nil {
		return nil, errors.New("gmm: WrapDownlinkSecure: nil SecurityContext")
	}
	if sht != SHTIntegrityOnly && sht != SHTIntegrityCiphered &&
		sht != SHTIntegrityNewContext && sht != SHTIntegrityCipheredNewContext {
		return nil, fmt.Errorf("gmm: WrapDownlinkSecure: SHT %d invalid", sht)
	}
	cipher := sht == SHTIntegrityCiphered || sht == SHTIntegrityCipheredNewContext

	// Cipher the inner NAS (NEA0 = passthrough for null cipher).
	inner := plainNAS
	if cipher {
		switch sec.EncAlgID {
		case AlgIDNEA2:
			out, err := mmt_crypto.NEA2(sec.KNASenc, sec.DLCount, nasBearer, DirDownlink, plainNAS)
			if err != nil {
				return nil, fmt.Errorf("gmm: NEA2 downlink: %w", err)
			}
			inner = out
		case AlgIDNEA0:
			// Null ciphering is an explicit negotiated algorithm, not a
			// fallback. Integrity protection is still applied below.
		default:
			return nil, fmt.Errorf("gmm: unsupported downlink NAS ciphering algorithm NEA%d", sec.EncAlgID)
		}
	}

	sqn := byte(sec.DLCount & 0xFF)
	// MAC input = SQN ‖ inner.
	macInput := append([]byte{sqn}, inner...)
	var mac []byte
	switch sec.IntAlgID {
	case AlgIDNIA2:
		m, err := mmt_crypto.NIA2(sec.KNASint, sec.DLCount, nasBearer, DirDownlink, macInput)
		if err != nil {
			return nil, fmt.Errorf("gmm: NIA2 downlink: %w", err)
		}
		mac = m
	case AlgIDNIA0:
		mac = mmt_crypto.NIA0()
	default:
		return nil, fmt.Errorf("gmm: unsupported downlink NAS integrity algorithm NIA%d", sec.IntAlgID)
	}
	if len(mac) != 4 {
		return nil, fmt.Errorf("gmm: MAC length %d, want 4", len(mac))
	}

	out := make([]byte, 0, 7+len(inner))
	out = append(out, 0x7e) // EPD = 5GMM
	out = append(out, sht)
	out = append(out, mac...)
	out = append(out, sqn)
	out = append(out, inner...)
	return out, nil
}

// UnwrapUplinkSecure validates a security-protected uplink NAS PDU
// and returns the inner plain NAS message. NAS COUNT is reconstructed
// as (sec.ULCount & 0xFFFFFF00) | wire SQN — i.e. the low 8 bits come
// from the wire and the high 24 from the receiver's tracker. On
// rollover the caller is responsible for incrementing the high bits.
//
// On success the SecurityContext's ULCount is advanced past this
// message. The caller persists the updated SecurityContext.
//
// pdu format: byte 0 EPD ‖ byte 1 SHT ‖ bytes 2..5 MAC ‖ byte 6 SQN
//
//	‖ bytes 7.. inner.
func UnwrapUplinkSecure(sec *SecurityContext, pdu []byte) ([]byte, error) {
	if sec == nil {
		return nil, errors.New("gmm: UnwrapUplinkSecure: nil SecurityContext")
	}
	if len(pdu) < 7 {
		return nil, fmt.Errorf("gmm: secure PDU truncated (%d bytes)", len(pdu))
	}
	if pdu[0] != 0x7e {
		return nil, fmt.Errorf("gmm: unexpected EPD 0x%02x", pdu[0])
	}
	sht := pdu[1]
	cipher := sht == SHTIntegrityCiphered || sht == SHTIntegrityCipheredNewContext
	if sht != SHTIntegrityOnly && sht != SHTIntegrityCiphered &&
		sht != SHTIntegrityNewContext && sht != SHTIntegrityCipheredNewContext {
		return nil, fmt.Errorf("gmm: unexpected uplink SHT %d", sht)
	}
	macWire := pdu[2:6]
	sqn := pdu[6]
	inner := pdu[7:]

	// Reconstruct full COUNT from receiver's high bits + wire low byte.
	count := (sec.ULCount &^ 0xFF) | uint32(sqn)
	// Detect a wrap-around: if the wire SQN is much lower than our
	// last-seen SQN, the high 24 bits must have incremented. Slice
	// 2c is single-test scope so we keep it simple and reject
	// out-of-order (real AMF would handle wrap properly).
	if count < sec.ULCount {
		return nil, fmt.Errorf("gmm: uplink SQN %d < tracker %d (replay or wrap)", sqn, sec.ULCount&0xFF)
	}

	macInput := append([]byte{sqn}, inner...)
	var macWant []byte
	switch sec.IntAlgID {
	case AlgIDNIA2:
		m, err := mmt_crypto.NIA2(sec.KNASint, count, nasBearer, DirUplink, macInput)
		if err != nil {
			return nil, fmt.Errorf("gmm: NIA2 uplink: %w", err)
		}
		macWant = m
	case AlgIDNIA0:
		macWant = mmt_crypto.NIA0()
	default:
		return nil, fmt.Errorf("gmm: unsupported uplink NAS integrity algorithm NIA%d", sec.IntAlgID)
	}
	if !ctEqual(macWire, macWant) {
		return nil, fmt.Errorf("gmm: NAS MAC mismatch (count=%d sqn=%d)", count, sqn)
	}

	plain := inner
	if cipher {
		switch sec.EncAlgID {
		case AlgIDNEA2:
			out, err := mmt_crypto.NEA2(sec.KNASenc, count, nasBearer, DirUplink, inner)
			if err != nil {
				return nil, fmt.Errorf("gmm: NEA2 uplink: %w", err)
			}
			plain = out
		case AlgIDNEA0:
		default:
			return nil, fmt.Errorf("gmm: unsupported uplink NAS ciphering algorithm NEA%d", sec.EncAlgID)
		}
	}

	// Advance UL count past this message.
	sec.ULCount = count + 1
	return plain, nil
}

// ctEqual is a constant-time byte-slice comparator. Spec-grounded:
// crypto/subtle.ConstantTimeCompare returns 1 only when slices are
// equal AND of the same length, which is exactly the MAC check.
func ctEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}
