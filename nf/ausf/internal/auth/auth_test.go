// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package auth_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/auth"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}

// TestComputeHXRES_Star_MatchesSpecDerivation verifies the
// TS 33.501 §6.1.3.2.0 step 5 formula:
//
//	HXRES* = first 128 bits of SHA-256(RAND || XRES*)
//
// directly against a recomputed SHA-256 — no canonical 3GPP vector
// exists for this in-the-clear since it composes RAND × XRES*.
func TestComputeHXRES_Star_MatchesSpecDerivation(t *testing.T) {
	rand := mustHex(t, "23553cbe9637a89d218ae64dae47bf35") // TS 35.207 RAND
	// XRES* in 5G-AKA is 16 bytes (left-aligned, padded if RES from
	// Milenage is shorter). For the test, just use a 16-byte string.
	xresStar := mustHex(t, "0102030405060708090a0b0c0d0e0f10")

	got, err := auth.ComputeHXRES_Star(rand, xresStar)
	if err != nil {
		t.Fatalf("ComputeHXRES_Star: %v", err)
	}
	h := sha256.New()
	h.Write(rand)
	h.Write(xresStar)
	want := h.Sum(nil)[:16]

	if string(got) != string(want) {
		t.Errorf("HXRES*=%x, want %x", got, want)
	}
}

func TestComputeHXRES_Star_RejectsBadLengths(t *testing.T) {
	if _, err := auth.ComputeHXRES_Star(make([]byte, 15), make([]byte, 16)); err == nil {
		t.Error("RAND=15 should error")
	}
	if _, err := auth.ComputeHXRES_Star(make([]byte, 16), make([]byte, 17)); err == nil {
		t.Error("XRES*=17 should error")
	}
}

func TestDeriveKSEAF_Shape(t *testing.T) {
	kausf := make([]byte, 32)
	for i := range kausf {
		kausf[i] = byte(i)
	}
	kseaf, err := auth.DeriveKSEAF(kausf, "5G:mnc012.mcc345.3gppnetwork.org")
	if err != nil {
		t.Fatalf("DeriveKSEAF: %v", err)
	}
	if len(kseaf) != 32 {
		t.Errorf("K_SEAF len=%d, want 32", len(kseaf))
	}
}

func TestDeriveKSEAF_RejectsBadKAUSF(t *testing.T) {
	if _, err := auth.DeriveKSEAF(make([]byte, 31), "5G:..."); err == nil {
		t.Error("K_AUSF=31 should error")
	}
	if _, err := auth.DeriveKSEAF(make([]byte, 32), ""); err == nil {
		t.Error("empty SN-Name should error")
	}
}

func TestResMatchesXres_TrueOnEqual(t *testing.T) {
	a := mustHex(t, "0102030405060708090a0b0c0d0e0f10")
	b := mustHex(t, "0102030405060708090a0b0c0d0e0f10")
	if !auth.ResMatchesXres(a, b) {
		t.Error("equal slices should match")
	}
}

func TestResMatchesXres_FalseOnDiff(t *testing.T) {
	a := mustHex(t, "0102030405060708090a0b0c0d0e0f10")
	b := mustHex(t, "0102030405060708090a0b0c0d0e0f11")
	if auth.ResMatchesXres(a, b) {
		t.Error("different slices should not match")
	}
}

func TestResMatchesXres_FalseOnDifferentLength(t *testing.T) {
	if auth.ResMatchesXres(make([]byte, 16), make([]byte, 15)) {
		t.Error("different-length slices should not match")
	}
}
