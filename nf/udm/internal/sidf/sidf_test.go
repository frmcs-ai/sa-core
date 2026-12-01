// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package sidf

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	mmtcrypto "github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
)

// bcdMSIN packs MSIN digits into BCD bytes (low nibble first, 0xF pad),
// the plaintext form the SUCI scheme conceals.
func bcdMSIN(msin string) []byte {
	out := make([]byte, 0, (len(msin)+1)/2)
	for i := 0; i < len(msin); i += 2 {
		lo := msin[i] - '0'
		hi := byte(0x0F)
		if i+1 < len(msin) {
			hi = msin[i+1] - '0'
		}
		out = append(out, lo|(hi<<4))
	}
	return out
}

func TestDeconceal_NullScheme(t *testing.T) {
	d := New(nil) // no HN keys needed for null scheme
	supi, err := d.Deconceal("suci-0-001-01-0-0-0-0000000042")
	if err != nil {
		t.Fatalf("Deconceal: %v", err)
	}
	if supi != "imsi-001010000000042" {
		t.Errorf("supi = %q, want imsi-001010000000042", supi)
	}
}

func TestDeconceal_NotSUCI(t *testing.T) {
	d := New(nil)
	if _, err := d.Deconceal("imsi-001010000000001"); !errors.Is(err, ErrNotSUCI) {
		t.Errorf("expected ErrNotSUCI for a SUPI, got %v", err)
	}
}

func TestDeconceal_Malformed(t *testing.T) {
	d := New(nil)
	for _, bad := range []string{"suci-0-001-01-0-0-0", "suci-1-001-01-0-0-0-42", "suci-0-001-01-0-9-0-42"} {
		if _, err := d.Deconceal(bad); err == nil {
			t.Errorf("expected error for %q, got nil", bad)
		}
	}
}

func TestDeconceal_ProfileA_RoundTrip(t *testing.T) {
	// HN keypair (X25519).
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hnPub := priv.PublicKey().Bytes()
	const keyID = 7
	d := New([]HNKey{{KeyID: keyID, PrivKeyHex: hex.EncodeToString(priv.Bytes())}})

	// UE conceals the MSIN.
	ue, err := mmtcrypto.NewProfileA(nil)
	if err != nil {
		t.Fatal(err)
	}
	const msin = "0123456789"
	ephPub, ct, mac, err := ue.Protect(hnPub, bcdMSIN(msin))
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	schemeOutput := hex.EncodeToString(append(append(append([]byte{}, ephPub...), ct...), mac...))
	suci := "suci-0-001-01-0-1-7-" + schemeOutput

	supi, err := d.Deconceal(suci)
	if err != nil {
		t.Fatalf("Deconceal: %v", err)
	}
	if supi != "imsi-001010123456789" {
		t.Errorf("supi = %q, want imsi-001010123456789", supi)
	}
}

func TestDeconceal_ProfileB_RoundTrip(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hnPub := priv.PublicKey().Bytes() // P-256 uncompressed; NewProfileB expects compressed
	// Compress the point for the UE Protect (mmt_crypto Profile B takes
	// a compressed X9.62 point).
	compressed := compressP256(hnPub)
	const keyID = 3
	d := New([]HNKey{{KeyID: keyID, PrivKeyHex: hex.EncodeToString(priv.Bytes())}})

	ue, err := mmtcrypto.NewProfileB(nil)
	if err != nil {
		t.Fatal(err)
	}
	const msin = "5551234"
	ephPub, ct, mac, err := ue.Protect(compressed, bcdMSIN(msin))
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	schemeOutput := hex.EncodeToString(append(append(append([]byte{}, ephPub...), ct...), mac...))
	suci := "suci-0-234-99-0-2-3-" + schemeOutput

	supi, err := d.Deconceal(suci)
	if err != nil {
		t.Fatalf("Deconceal: %v", err)
	}
	if supi != "imsi-234995551234" {
		t.Errorf("supi = %q, want imsi-234995551234", supi)
	}
}

// compressP256 turns a 65-byte uncformatted (0x04 X Y) point into the
// 33-byte compressed X9.62 form (0x02/0x03 X).
func compressP256(uncompressed []byte) []byte {
	if len(uncompressed) != 65 || uncompressed[0] != 0x04 {
		return uncompressed
	}
	x := uncompressed[1:33]
	yLSB := uncompressed[64] & 1
	out := make([]byte, 33)
	out[0] = 0x02 | yLSB
	copy(out[1:], x)
	return out
}
