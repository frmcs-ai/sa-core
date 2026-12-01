// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package mmt_crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestProfileARoundTrip(t *testing.T) {
	// Generate HN key pair.
	hnPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hnPubKey := hnPriv.PublicKey().Bytes()
	hnPrivKey := hnPriv.Bytes()

	msin := []byte("0000000001") // 10-digit MSIN

	// UE side: protect (conceal SUPI into SUCI).
	ueECIES, err := NewProfileA(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubKey, ciphertext, mac, err := ueECIES.Protect(hnPubKey, msin)
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	if len(pubKey) != 32 {
		t.Errorf("ephemeral pubkey len = %d, want 32", len(pubKey))
	}
	if len(ciphertext) != len(msin) {
		t.Errorf("ciphertext len = %d, want %d", len(ciphertext), len(msin))
	}
	if len(mac) != 8 {
		t.Errorf("MAC len = %d, want 8", len(mac))
	}
	if bytes.Equal(ciphertext, msin) {
		t.Error("ciphertext should differ from plaintext")
	}

	// HN side: unprotect (de-conceal SUCI to recover MSIN).
	hnECIES, err := NewProfileA(hnPrivKey)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := hnECIES.Unprotect(pubKey, ciphertext, mac)
	if err != nil {
		t.Fatalf("Unprotect: %v", err)
	}
	if !bytes.Equal(recovered, msin) {
		t.Errorf("recovered %q, want %q", recovered, msin)
	}
}

func TestProfileAMACTamperDetection(t *testing.T) {
	hnPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	hnPubKey := hnPriv.PublicKey().Bytes()
	hnPrivKey := hnPriv.Bytes()

	ueECIES, _ := NewProfileA(nil)
	pubKey, ciphertext, mac, _ := ueECIES.Protect(hnPubKey, []byte("secret"))

	// Tamper with ciphertext.
	ciphertext[0] ^= 0xFF

	hnECIES, _ := NewProfileA(hnPrivKey)
	_, err := hnECIES.Unprotect(pubKey, ciphertext, mac)
	if err != ErrMACMismatch {
		t.Errorf("expected ErrMACMismatch, got %v", err)
	}
}

func TestProfileBRoundTrip(t *testing.T) {
	// Generate HN P-256 key pair.
	hnPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hnPubKey := compressP256(hnPriv.PublicKey()) // 33-byte compressed
	hnPrivKey := hnPriv.Bytes()                  // 32-byte scalar

	msin := []byte("1234567890")

	// UE side: protect.
	ueECIES, err := NewProfileB(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubKey, ciphertext, mac, err := ueECIES.Protect(hnPubKey, msin)
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	if len(pubKey) != 33 {
		t.Errorf("ephemeral pubkey len = %d, want 33 (compressed P-256)", len(pubKey))
	}
	if bytes.Equal(ciphertext, msin) {
		t.Error("ciphertext should differ from plaintext")
	}

	// HN side: unprotect.
	hnECIES, err := NewProfileB(hnPrivKey)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := hnECIES.Unprotect(pubKey, ciphertext, mac)
	if err != nil {
		t.Fatalf("Unprotect: %v", err)
	}
	if !bytes.Equal(recovered, msin) {
		t.Errorf("recovered %q, want %q", recovered, msin)
	}
}

func TestProfileBMACTamperDetection(t *testing.T) {
	hnPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	hnPubKey := compressP256(hnPriv.PublicKey())
	hnPrivKey := hnPriv.Bytes()

	ueECIES, _ := NewProfileB(nil)
	pubKey, ciphertext, mac, _ := ueECIES.Protect(hnPubKey, []byte("secret"))

	// Tamper with MAC tag.
	mac[0] ^= 0xFF

	hnECIES, _ := NewProfileB(hnPrivKey)
	_, err := hnECIES.Unprotect(pubKey, ciphertext, mac)
	if err != ErrMACMismatch {
		t.Errorf("expected ErrMACMismatch, got %v", err)
	}
}

func TestX963KDFLength(t *testing.T) {
	key := make([]byte, 32)
	info := make([]byte, 32)
	out := x963KDF(info, key, 64)
	if len(out) != 64 {
		t.Errorf("KDF output len = %d, want 64", len(out))
	}
	// Different sharedInfo → different output.
	info2 := make([]byte, 32)
	info2[0] = 1
	out2 := x963KDF(info2, key, 64)
	if bytes.Equal(out, out2) {
		t.Error("different sharedInfo should produce different output")
	}
}
