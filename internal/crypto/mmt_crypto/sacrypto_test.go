// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package mmt_crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Test Set 1 from TS 35.207 §4 — the Milenage canonical test vectors.
// Chosen because every textbook cross-checks against them.
func TestMilenageTestSet1(t *testing.T) {
	k := mustHex(t, "465b5ce8b199b49faa5f0a2ee238a6bc")
	op := mustHex(t, "cdc202d5123e20f62b6d676ac72cb318")
	rand := mustHex(t, "23553cbe9637a89d218ae64dae47bf35")
	sqn := mustHex(t, "ff9bb4d0b607")
	amf := mustHex(t, "b9b9")

	m := NewMilenage(op)

	mac, err := m.F1(k, rand, sqn, amf)
	if err != nil {
		t.Fatalf("f1: %v", err)
	}
	wantMAC := mustHex(t, "4a9ffac354dfafb3")
	if !bytes.Equal(mac, wantMAC) {
		t.Errorf("MAC-A got %x want %x", mac, wantMAC)
	}

	res, ck, ik, ak, err := m.F2345(k, rand)
	if err != nil {
		t.Fatalf("f2345: %v", err)
	}
	if !bytes.Equal(res, mustHex(t, "a54211d5e3ba50bf")) {
		t.Errorf("RES wrong: %x", res)
	}
	if !bytes.Equal(ck, mustHex(t, "b40ba9a3c58b2a05bbf0d987b21bf8cb")) {
		t.Errorf("CK wrong: %x", ck)
	}
	if !bytes.Equal(ik, mustHex(t, "f769bcd751044604127672711c6d3441")) {
		t.Errorf("IK wrong: %x", ik)
	}
	if !bytes.Equal(ak, mustHex(t, "aa689c648370")) {
		t.Errorf("AK wrong: %x", ak)
	}

	// f5* sanity — just ensure we get 6 bytes without error.
	ak2, err := m.F5Star(k, rand)
	if err != nil || len(ak2) != 6 {
		t.Errorf("f5*: len=%d err=%v", len(ak2), err)
	}
}

func TestMakeOPc(t *testing.T) {
	// TS 35.207 Test Set 1 OPc.
	k := mustHex(t, "465b5ce8b199b49faa5f0a2ee238a6bc")
	op := mustHex(t, "cdc202d5123e20f62b6d676ac72cb318")
	opc, err := MakeOPc(k, op)
	if err != nil {
		t.Fatal(err)
	}
	want := mustHex(t, "cd63cb71954a9f4e48a5994e37a02baf")
	if !bytes.Equal(opc, want) {
		t.Errorf("OPc = %x, want %x", opc, want)
	}
}

func TestSetOPcAvoidsRecompute(t *testing.T) {
	k := mustHex(t, "465b5ce8b199b49faa5f0a2ee238a6bc")
	op := mustHex(t, "cdc202d5123e20f62b6d676ac72cb318")
	rand := mustHex(t, "23553cbe9637a89d218ae64dae47bf35")
	opc, _ := MakeOPc(k, op)

	// Direct: uses OP.
	mA := NewMilenage(op)
	resA, _, _, _, _ := mA.F2345(k, rand)
	// Cached: uses pre-computed OPc.
	mB := NewMilenage(nil)
	mB.SetOPc(opc)
	resB, _, _, _, _ := mB.F2345(k, rand)
	if !bytes.Equal(resA, resB) {
		t.Errorf("RES with/without cached OPc differs: %x vs %x", resA, resB)
	}
}

func TestKDFKnownVector(t *testing.T) {
	// HMAC-SHA-256 test vector: key=0x20×"0b", data="Hi There", expected tag.
	key := bytes.Repeat([]byte{0x0b}, 20)
	out := KDF(key, []byte("Hi There"))
	want := mustHex(t, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
	if !bytes.Equal(out, want) {
		t.Errorf("HMAC-SHA-256 KDF vector failed: %x", out)
	}
}

func TestConvA2A4ShapeAndLength(t *testing.T) {
	ck := mustHex(t, "b40ba9a3c58b2a05bbf0d987b21bf8cb")
	ik := mustHex(t, "f769bcd751044604127672711c6d3441")
	sn := ServingNetworkName("001", "01")
	kausf, err := ConvA2(ck, ik, sn, mustHex(t, "aa689c648370"))
	if err != nil || len(kausf) != 32 {
		t.Fatalf("A2: len=%d err=%v", len(kausf), err)
	}
	resStar, err := ConvA4(ck, ik, sn, mustHex(t, "23553cbe9637a89d218ae64dae47bf35"),
		mustHex(t, "a54211d5e3ba50bf"))
	if err != nil || len(resStar) != 16 {
		t.Errorf("A4: len=%d err=%v", len(resStar), err)
	}
}

func TestServingNetworkName(t *testing.T) {
	got := ServingNetworkName("001", "01")
	want := "5G:mnc001.mcc001.3gppnetwork.org"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
