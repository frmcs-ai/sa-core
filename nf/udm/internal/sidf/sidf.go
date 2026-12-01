// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package sidf implements the Subscription Identifier De-concealing
// Function (TS 33.501 §6.12.2). The SIDF is a service of the UDM: it
// de-conceals a SUCI (Subscription Concealed Identifier) back to the
// SUPI so the UDM can look the subscriber up. Only the UDM holds the
// home-network private key, which is why the SIDF lives here and not
// in the AUSF or AMF.
//
// The SUCI arrives in the SBI NAI form (TS 23.003 §2.2B / TS 29.503):
//
//	suci-0-<mcc>-<mnc>-<routingInd>-<protScheme>-<hnPubKeyId>-<schemeOutput>
//
// supi type 0 = IMSI. protScheme 0 = null (schemeOutput is the plain
// MSIN), 1 = ECIES Profile A (X25519), 2 = ECIES Profile B (secp256r1)
// (TS 33.501 Annex C). For the ECIES schemes schemeOutput is the hex
// of (ephemeral public key ‖ ciphertext ‖ MAC tag); de-concealment
// recovers the BCD-encoded MSIN.
package sidf

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	mmtcrypto "github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
)

// ErrNotSUCI is returned by Deconceal when the identifier is not a SUCI
// (e.g. already a SUPI) — callers use it as a bare passthrough signal.
var ErrNotSUCI = errors.New("sidf: not a SUCI")

// HNKey is a provisioned home-network key pair identity: the private
// key (hex) selected by the SUCI's Home Network Public Key Id.
type HNKey struct {
	KeyID      uint8
	PrivKeyHex string
}

// Deconcealer resolves SUCIs to SUPIs using the provisioned HN keys.
// It is immutable after construction and safe for concurrent use.
type Deconcealer struct {
	keys map[uint8]string // hnPubKeyId → private key hex
}

// New builds a Deconcealer from the provisioned HN keys. A Deconcealer
// with no keys still resolves null-scheme SUCIs (no crypto needed).
func New(keys []HNKey) *Deconcealer {
	m := make(map[uint8]string, len(keys))
	for _, k := range keys {
		m[k.KeyID] = k.PrivKeyHex
	}
	return &Deconcealer{keys: m}
}

// IsSUCI reports whether id is in SUCI NAI form.
func IsSUCI(id string) bool { return strings.HasPrefix(id, "suci-") }

// Deconceal resolves a SUCI NAI string to a SUPI ("imsi-<mcc><mnc><msin>").
// If id is not a SUCI it returns ErrNotSUCI so the caller can use id as
// a SUPI directly.
func (d *Deconcealer) Deconceal(id string) (string, error) {
	if !IsSUCI(id) {
		return "", ErrNotSUCI
	}
	// suci - supiType - mcc - mnc - routingInd - protScheme - hnPubKeyId - schemeOutput
	parts := strings.Split(id, "-")
	if len(parts) != 8 {
		return "", fmt.Errorf("sidf: malformed SUCI (%d fields, want 8)", len(parts))
	}
	if parts[1] != "0" {
		return "", fmt.Errorf("sidf: unsupported SUPI type %q (only IMSI/0)", parts[1])
	}
	mcc, mnc := parts[2], parts[3]
	protScheme := parts[5]
	hnKeyID := parts[6]
	schemeOutput := parts[7]

	if mcc == "" || mnc == "" {
		return "", errors.New("sidf: empty MCC/MNC in SUCI")
	}

	switch protScheme {
	case "0": // null scheme — schemeOutput is the cleartext MSIN
		if schemeOutput == "" {
			return "", errors.New("sidf: null-scheme SUCI has empty MSIN")
		}
		return "imsi-" + mcc + mnc + schemeOutput, nil
	case "1", "2":
		profile := "A"
		if protScheme == "2" {
			profile = "B"
		}
		privHex, err := d.keyForID(hnKeyID)
		if err != nil {
			return "", err
		}
		raw, err := hex.DecodeString(schemeOutput)
		if err != nil {
			return "", fmt.Errorf("sidf: scheme output not hex: %w", err)
		}
		ephPub, ciphertext, mac, err := splitECIES(raw, profile)
		if err != nil {
			return "", err
		}
		privKey, err := hex.DecodeString(privHex)
		if err != nil {
			return "", fmt.Errorf("sidf: bad HN private key hex: %w", err)
		}
		msinBCD, err := mmtcrypto.ECIESDecrypt(privKey, profile, ephPub, ciphertext, mac)
		if err != nil {
			return "", fmt.Errorf("sidf: ECIES de-conceal: %w", err)
		}
		return "imsi-" + mcc + mnc + decodeBCDMSIN(msinBCD), nil
	default:
		return "", fmt.Errorf("sidf: unsupported protection scheme %q", protScheme)
	}
}

func (d *Deconcealer) keyForID(hnKeyID string) (string, error) {
	var id uint8
	if _, err := fmt.Sscanf(hnKeyID, "%d", &id); err != nil {
		return "", fmt.Errorf("sidf: bad HN public key id %q: %w", hnKeyID, err)
	}
	priv, ok := d.keys[id]
	if !ok {
		return "", fmt.Errorf("sidf: no home-network private key for key id %d", id)
	}
	return priv, nil
}

// splitECIES slices a raw ECIES scheme output into its three parts.
// Profile A uses a 32-byte X25519 ephemeral key; Profile B uses a
// 33-byte compressed secp256r1 point. The MAC tag is 8 bytes
// (TS 33.501 Annex C.3/C.4).
func splitECIES(raw []byte, profile string) (ephPub, ciphertext, mac []byte, err error) {
	pkLen := 32
	if profile == "B" {
		pkLen = 33
	}
	const macLen = 8
	if len(raw) < pkLen+macLen+1 {
		return nil, nil, nil, fmt.Errorf("sidf: ECIES output too short: %d bytes (need >= %d)", len(raw), pkLen+macLen+1)
	}
	ephPub = raw[:pkLen]
	mac = raw[len(raw)-macLen:]
	ciphertext = raw[pkLen : len(raw)-macLen]
	return ephPub, ciphertext, mac, nil
}

// decodeBCDMSIN decodes BCD-packed MSIN bytes to a digit string: each
// byte holds two BCD digits, low nibble first; nibble ≥ 0xA is padding.
func decodeBCDMSIN(b []byte) string {
	digits := make([]byte, 0, len(b)*2)
	for _, x := range b {
		lo, hi := x&0x0F, (x>>4)&0x0F
		if lo < 0x0A {
			digits = append(digits, '0'+lo)
		}
		if hi < 0x0A {
			digits = append(digits, '0'+hi)
		}
	}
	return string(digits)
}
