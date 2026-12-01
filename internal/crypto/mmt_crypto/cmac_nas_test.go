// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package mmt_crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 4493 §4 test vectors — the canonical AES-CMAC reference set.
// Every CMAC implementation is tested against these.
func TestCMACRFC4493Vectors(t *testing.T) {
	key := mustHex(t, "2b7e151628aed2a6abf7158809cf4f3c")

	cases := []struct {
		name, msgHex, macHex string
	}{
		{"empty", "", "bb1d6929e95937287fa37d129b756746"},
		{"16B", "6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c"},
		{"40B",
			"6bc1bee22e409f96e93d7e117393172a" +
				"ae2d8a571e03ac9c9eb76fac45af8e51" +
				"30c81c46a35ce411",
			"dfa66747de9ae63030ca32611497c827"},
		{"64B",
			"6bc1bee22e409f96e93d7e117393172a" +
				"ae2d8a571e03ac9c9eb76fac45af8e51" +
				"30c81c46a35ce411e5fbc1191a0a52ef" +
				"f69f2445df4f9b17ad2b417be66c3710",
			"51f0bebf7e3b9d92fc49741779363cfe"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			msg := mustHex(t, c.msgHex)
			want := mustHex(t, c.macHex)
			got, err := CMAC(key, msg, 16)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("got %x want %x", got, want)
			}
		})
	}
}

// TestNEA2RoundTrip — symmetric property: encrypt(encrypt(x)) == x.
func TestNEA2RoundTrip(t *testing.T) {
	key := mustHex(t, "d3c5d592327fb11c4035c6680af8c6d1")
	plain := []byte("Security Mode Complete payload")
	cipher, err := NEA2(key, 0x0000_0001, 1, NASDirUplink, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cipher, plain) {
		t.Fatal("NEA2 did not transform the plaintext")
	}
	back, err := NEA2(key, 0x0000_0001, 1, NASDirUplink, cipher)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, plain) {
		t.Errorf("round-trip failed: %s", back)
	}
}

func TestNIA2Shape(t *testing.T) {
	key := mustHex(t, "d3c5d592327fb11c4035c6680af8c6d1")
	mac, err := NIA2(key, 0, 1, NASDirDownlink, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if len(mac) != 4 {
		t.Errorf("NIA2 MAC len = %d, want 4", len(mac))
	}
	// Different count → different MAC.
	mac2, _ := NIA2(key, 1, 1, NASDirDownlink, []byte("x"))
	if bytes.Equal(mac, mac2) {
		t.Error("MAC should change when COUNT changes")
	}
}

func TestNEA0Passthrough(t *testing.T) {
	p := []byte{1, 2, 3, 4}
	if !bytes.Equal(NEA0(p), p) {
		t.Error("NEA0 must be passthrough")
	}
	if hex.EncodeToString(NIA0()) != "00000000" {
		t.Error("NIA0 must be 4 zero bytes")
	}
}
