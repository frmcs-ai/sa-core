// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package auth contains AUSF-side 5G-AKA derivations:
//
//   - HXRES* computation from RAND + XRES* (TS 33.501 §6.1.3.2.0
//     step 5).
//   - KSEAF derivation from KAUSF + SN-Name (TS 33.501 §A.6, via
//     mmt_crypto.ConvA6).
//   - Constant-time RES* / XRES* comparison.
//
// All functions are pure (no side effects, no external state).
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	mmtcrypto "github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
)

// ComputeHXRES_Star returns the 16-byte HXRES* per TS 33.501
// §6.1.3.2.0 step 5: HXRES* = first 128 bits of SHA-256(RAND || XRES*).
//
// AMF/SEAF computes HRES* the same way from RES* and compares to
// this value as a cheap reject path before sending RES* to AUSF.
func ComputeHXRES_Star(rand, xresStar []byte) ([]byte, error) {
	if len(rand) != 16 {
		return nil, fmt.Errorf("auth: RAND must be 16 bytes, got %d", len(rand))
	}
	if len(xresStar) != 16 {
		return nil, fmt.Errorf("auth: XRES* must be 16 bytes, got %d", len(xresStar))
	}
	h := sha256.New()
	h.Write(rand)
	h.Write(xresStar)
	sum := h.Sum(nil)
	out := make([]byte, 16)
	copy(out, sum[:16])
	return out, nil
}

// DeriveKSEAF derives K_SEAF from K_AUSF + SN-Name per TS 33.501 §A.6.
//
// Output is 32 bytes (256 bits). The AMF further derives K_AMF from
// K_SEAF + SUPI + ABBA via TS 33.501 §A.7 — that step happens AMF-side.
func DeriveKSEAF(kausf []byte, snName string) ([]byte, error) {
	if len(kausf) != 32 {
		return nil, fmt.Errorf("auth: K_AUSF must be 32 bytes, got %d", len(kausf))
	}
	if snName == "" {
		return nil, errors.New("auth: SN-Name is required")
	}
	kseaf, err := mmtcrypto.ConvA6(kausf, snName)
	if err != nil {
		return nil, fmt.Errorf("auth: ConvA6 (K_SEAF): %w", err)
	}
	return kseaf, nil
}

// ResMatchesXres returns true iff resFromUE equals the stored
// xresStarStored, compared in constant time. Lengths must be equal
// (16 bytes for 5G-AKA); a length mismatch returns false without
// timing leakage.
func ResMatchesXres(resFromUE, xresStarStored []byte) bool {
	return subtle.ConstantTimeCompare(resFromUE, xresStarStored) == 1
}
