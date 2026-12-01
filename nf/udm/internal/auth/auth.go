// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package auth mints 5G-AKA Authentication Vectors per TS 33.501
// §6.1.3.1, using Milenage primitives from internal/crypto/mmt_crypto.
//
// The package is intentionally side-effect-free: Mint takes (K, OPc,
// AMF, SQN, RAND, SN-Name) and returns the AV. The caller owns the
// SQN bump and the persistence — separation of concerns keeps the
// crypto math greppable and unit-testable against TS 35.207 vectors.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	mmtcrypto "github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
)

// Inputs are the fixed-size raw byte material per TS 33.102 §6.3.
type Inputs struct {
	// K is the 128-bit subscriber permanent key (TS 35.205 §5).
	K []byte
	// OPc is the operator-customised 128-bit value (TS 35.205 §8.3).
	OPc []byte
	// AMF is the 16-bit Authentication Management Field (TS 33.102
	// §6.3.2).
	AMF []byte
	// SQN is the 48-bit sequence number to embed in this AV
	// (TS 33.102 §C.1). Phase-1 caller bumps the persisted floor by 1.
	SQN []byte
	// RAND is the 128-bit challenge. Optional: when nil, Mint
	// generates a fresh one via crypto/rand.
	RAND []byte
	// SnName is "5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org" per
	// TS 33.501 §6.1.1.4.
	SnName string
}

// AV is the produced 5G-AKA Authentication Vector. Field widths and
// derivations are spec-fixed (TS 33.501 §6.1.3.2, TS 33.102 §6.3.2).
type AV struct {
	RAND     []byte // 16 bytes (TS 33.102 §6.3.1)
	AUTN     []byte // 16 bytes = SQN⊕AK(6) || AMF(2) || MAC(8) (TS 33.102 §6.3.2)
	XresStar []byte // 16 bytes (TS 33.501 §A.4)
	KAUSF    []byte // 32 bytes (TS 33.501 §A.2)
	// SQN echoed back so the caller knows which SQN floor to persist.
	SQN []byte
}

// Mint computes the 5G-AKA AV from inputs. Returns an error on
// invalid input lengths; returns the AV otherwise. Pure function —
// safe for concurrent use.
//
// Spec map:
//
//	MAC-A    = Milenage.F1 (TS 35.206 §4 + TS 35.207 Test Set 1)
//	RES/CK/IK/AK = Milenage.F2345
//	AUTN     = SQN⊕AK || AMF || MAC-A (TS 33.102 §6.3.2)
//	XRES*    = ConvA4(CK,IK,SnName,RAND,RES) (TS 33.501 §A.4)
//	KAUSF    = ConvA2(CK,IK,SnName,SQN⊕AK)   (TS 33.501 §A.2)
func Mint(in Inputs) (AV, error) {
	if len(in.K) != 16 {
		return AV{}, fmt.Errorf("auth: K must be 16 bytes, got %d", len(in.K))
	}
	if len(in.OPc) != 16 {
		return AV{}, fmt.Errorf("auth: OPc must be 16 bytes, got %d", len(in.OPc))
	}
	if len(in.AMF) != 2 {
		return AV{}, fmt.Errorf("auth: AMF must be 2 bytes, got %d", len(in.AMF))
	}
	if len(in.SQN) != 6 {
		return AV{}, fmt.Errorf("auth: SQN must be 6 bytes, got %d", len(in.SQN))
	}
	if in.SnName == "" {
		return AV{}, errors.New("auth: SnName is required")
	}

	rnd := in.RAND
	if rnd == nil {
		rnd = make([]byte, 16)
		if _, err := rand.Read(rnd); err != nil {
			return AV{}, fmt.Errorf("auth: read RAND: %w", err)
		}
	} else if len(rnd) != 16 {
		return AV{}, fmt.Errorf("auth: RAND (if supplied) must be 16 bytes, got %d", len(in.RAND))
	}

	m := mmtcrypto.NewMilenage(nil)
	m.SetOPc(in.OPc)

	mac, err := m.F1(in.K, rnd, in.SQN, in.AMF)
	if err != nil {
		return AV{}, fmt.Errorf("auth: F1: %w", err)
	}
	res, ck, ik, ak, err := m.F2345(in.K, rnd)
	if err != nil {
		return AV{}, fmt.Errorf("auth: F2345: %w", err)
	}

	sqnXorAK := xor6(in.SQN, ak)
	autn := make([]byte, 0, 16)
	autn = append(autn, sqnXorAK...) // 6
	autn = append(autn, in.AMF...)   // 2
	autn = append(autn, mac...)      // 8 (TS 35.206 §4.1 Table 3 — MAC-A is 64 bits)

	xresStar, err := mmtcrypto.ConvA4(ck, ik, in.SnName, rnd, res)
	if err != nil {
		return AV{}, fmt.Errorf("auth: ConvA4 (XRES*): %w", err)
	}
	kausf, err := mmtcrypto.ConvA2(ck, ik, in.SnName, sqnXorAK)
	if err != nil {
		return AV{}, fmt.Errorf("auth: ConvA2 (KAUSF): %w", err)
	}

	return AV{
		RAND:     rnd,
		AUTN:     autn,
		XresStar: xresStar,
		KAUSF:    kausf,
		SQN:      append([]byte(nil), in.SQN...),
	}, nil
}

// EAPAKAPrimeAV is a transformed AKA' authentication vector
// (TS 33.501 Annex F): RAND, AUTN, the transformed keys CK'/IK', and
// the raw XRES the AUSF compares AT_RES against.
type EAPAKAPrimeAV struct {
	RAND    []byte // 16
	AUTN    []byte // 16
	CKPrime []byte // 16
	IKPrime []byte // 16
	XRES    []byte // AKA RES (4..16 octets)
	SQN     []byte // 6, echoed for the SQN floor
}

// MintEAPAKAPrime computes an EAP-AKA' transformed AV (RFC 9048 +
// TS 33.501 Annex F). The AMF-separation bit MUST be set in the AMF
// field for EAP-AKA' (RFC 9048 §3.3); the caller supplies it in
// in.AMF. The network name used to derive CK'/IK' is in.SnName (for
// 5G, the serving-network name, TS 33.501 Annex F).
func MintEAPAKAPrime(in Inputs) (EAPAKAPrimeAV, error) {
	if len(in.K) != 16 || len(in.OPc) != 16 || len(in.AMF) != 2 || len(in.SQN) != 6 {
		return EAPAKAPrimeAV{}, errors.New("auth: invalid input lengths for EAP-AKA'")
	}
	if in.SnName == "" {
		return EAPAKAPrimeAV{}, errors.New("auth: SnName is required")
	}
	rnd := in.RAND
	if rnd == nil {
		rnd = make([]byte, 16)
		if _, err := rand.Read(rnd); err != nil {
			return EAPAKAPrimeAV{}, fmt.Errorf("auth: read RAND: %w", err)
		}
	} else if len(rnd) != 16 {
		return EAPAKAPrimeAV{}, errors.New("auth: RAND must be 16 bytes")
	}

	m := mmtcrypto.NewMilenage(nil)
	m.SetOPc(in.OPc)
	mac, err := m.F1(in.K, rnd, in.SQN, in.AMF)
	if err != nil {
		return EAPAKAPrimeAV{}, fmt.Errorf("auth: F1: %w", err)
	}
	res, ck, ik, ak, err := m.F2345(in.K, rnd)
	if err != nil {
		return EAPAKAPrimeAV{}, fmt.Errorf("auth: F2345: %w", err)
	}
	sqnXorAK := xor6(in.SQN, ak)
	autn := make([]byte, 0, 16)
	autn = append(autn, sqnXorAK...)
	autn = append(autn, in.AMF...)
	autn = append(autn, mac...)

	ckp, ikp, err := mmtcrypto.DeriveCKPrimeIKPrime(ck, ik, in.SnName, sqnXorAK)
	if err != nil {
		return EAPAKAPrimeAV{}, fmt.Errorf("auth: derive CK'/IK': %w", err)
	}
	return EAPAKAPrimeAV{
		RAND: rnd, AUTN: autn, CKPrime: ckp, IKPrime: ikp,
		XRES: res, SQN: append([]byte(nil), in.SQN...),
	}, nil
}

// xor6 returns a fresh 6-byte slice = a XOR b. Inputs must be 6 bytes
// each (caller validates via Mint's length checks).
func xor6(a, b []byte) []byte {
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// ErrResyncMAC is returned by Resync when the AUTS MAC-S check fails —
// the AUTS did not come from the genuine USIM, so the SQN it carries
// must not be trusted.
var ErrResyncMAC = errors.New("auth: AUTS MAC-S verification failed")

// Resync recovers the UE's sequence number from an AUTS on a 5G-AKA
// synchronisation failure (TS 33.102 §6.3.5 + §C.3.2). The UE returns
//
//	AUTS = Conc(SQN_MS) ‖ MAC-S,  Conc(SQN_MS) = SQN_MS ⊕ AK*
//
// where AK* = f5*(K,RAND) and MAC-S = f1*(K,RAND,SQN_MS,AMF) with the
// AMF set to the all-zero dummy value (TS 33.102 §C.3.2: "the AMF used
// to calculate MAC-S assumes a dummy value of all zeros"). Resync
// extracts SQN_MS, VERIFIES MAC-S (rejecting a forged AUTS with
// ErrResyncMAC), and returns SQN_MS as 6 bytes so the caller can set
// the new SQN floor to SQN_MS and mint a fresh AV the UE will accept.
func Resync(k, opc, rand, auts []byte) (sqnMS []byte, err error) {
	if len(k) != 16 || len(opc) != 16 {
		return nil, fmt.Errorf("auth: Resync K/OPc must be 16 bytes")
	}
	if len(rand) != 16 {
		return nil, fmt.Errorf("auth: Resync RAND must be 16 bytes, got %d", len(rand))
	}
	if len(auts) != 14 {
		return nil, fmt.Errorf("auth: Resync AUTS must be 14 bytes, got %d", len(auts))
	}
	m := mmtcrypto.NewMilenage(nil)
	m.SetOPc(opc)

	akStar, err := m.F5Star(k, rand)
	if err != nil {
		return nil, fmt.Errorf("auth: f5*: %w", err)
	}
	// SQN_MS = AUTS[0:6] XOR AK*.
	sqnMS = xor6(auts[:6], akStar)

	// Verify MAC-S = f1*(K, RAND, SQN_MS, AMF=0x0000) == AUTS[6:14].
	macS, err := m.F1Star(k, rand, sqnMS, []byte{0x00, 0x00})
	if err != nil {
		return nil, fmt.Errorf("auth: f1*: %w", err)
	}
	if subtle.ConstantTimeCompare(macS, auts[6:]) != 1 {
		return nil, ErrResyncMAC
	}
	return sqnMS, nil
}
