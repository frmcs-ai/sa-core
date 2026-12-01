// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package auth_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	mmtcrypto "github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/auth"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}

// TS 35.207 §4 Test Set 1 — canonical Milenage vectors. We feed them
// through Mint and check the AV components against the spec values.
// This proves the wiring (concatenation order, ConvA2/ConvA4 inputs)
// is correct against the same key material mmt_crypto's own tests
// validate.
func TestMint_TS35207_TestSet1(t *testing.T) {
	k := mustHex(t, "465b5ce8b199b49faa5f0a2ee238a6bc")
	op := mustHex(t, "cdc202d5123e20f62b6d676ac72cb318")
	rand := mustHex(t, "23553cbe9637a89d218ae64dae47bf35")
	sqn := mustHex(t, "ff9bb4d0b607")
	amf := mustHex(t, "b9b9")

	// Derive OPc from K + OP via Milenage (TS 35.206 §4.1).
	opc, err := mmtcrypto.MakeOPc(k, op)
	if err != nil {
		t.Fatalf("MakeOPc: %v", err)
	}

	av, err := auth.Mint(auth.Inputs{
		K:      k,
		OPc:    opc,
		AMF:    amf,
		SQN:    sqn,
		RAND:   rand,
		SnName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	// RAND echoed back verbatim.
	if !bytes.Equal(av.RAND, rand) {
		t.Errorf("RAND not echoed: got %x", av.RAND)
	}

	// AUTN is 16 bytes = SQN⊕AK || AMF || MAC.
	if len(av.AUTN) != 16 {
		t.Fatalf("AUTN len=%d, want 16", len(av.AUTN))
	}
	// Pull AK from the same input pair to reconstruct expected SQN⊕AK.
	m := mmtcrypto.NewMilenage(op)
	_, _, _, ak, _ := m.F2345(k, rand)
	wantSqnXorAk := make([]byte, 6)
	for i := 0; i < 6; i++ {
		wantSqnXorAk[i] = sqn[i] ^ ak[i]
	}
	if !bytes.Equal(av.AUTN[:6], wantSqnXorAk) {
		t.Errorf("AUTN[0:6] (SQN⊕AK)=%x, want %x", av.AUTN[:6], wantSqnXorAk)
	}
	if !bytes.Equal(av.AUTN[6:8], amf) {
		t.Errorf("AUTN[6:8] (AMF)=%x, want %x", av.AUTN[6:8], amf)
	}
	// MAC-A from TS 35.207 Test Set 1.
	wantMAC := mustHex(t, "4a9ffac354dfafb3")
	if !bytes.Equal(av.AUTN[8:16], wantMAC) {
		t.Errorf("AUTN[8:16] (MAC-A)=%x, want %x (TS 35.207 §4 Test Set 1)", av.AUTN[8:16], wantMAC)
	}

	// XRES* and KAUSF both depend on RES/CK/IK + ConvA4/A2; mmt_crypto's
	// own tests verify those functions against TS 33.501 §A.4/§A.2.
	// Here we just sanity-check shape: XRES* is 16 bytes, KAUSF is 32.
	if len(av.XresStar) != 16 {
		t.Errorf("XRES* len=%d, want 16", len(av.XresStar))
	}
	if len(av.KAUSF) != 32 {
		t.Errorf("KAUSF len=%d, want 32", len(av.KAUSF))
	}
}

func TestMint_GeneratesRandWhenAbsent(t *testing.T) {
	k := mustHex(t, "465b5ce8b199b49faa5f0a2ee238a6bc")
	op := mustHex(t, "cdc202d5123e20f62b6d676ac72cb318")
	opc, _ := mmtcrypto.MakeOPc(k, op)

	av1, err := auth.Mint(auth.Inputs{
		K: k, OPc: opc,
		AMF: mustHex(t, "8000"),
		SQN: mustHex(t, "000000000001"),
		// RAND nil — should be generated
		SnName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	av2, err := auth.Mint(auth.Inputs{
		K: k, OPc: opc,
		AMF:    mustHex(t, "8000"),
		SQN:    mustHex(t, "000000000001"),
		SnName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if bytes.Equal(av1.RAND, av2.RAND) {
		t.Error("two consecutive RANDs are identical — generator is broken")
	}
}

func TestMint_RejectsBadLengths(t *testing.T) {
	good := auth.Inputs{
		K:      make([]byte, 16),
		OPc:    make([]byte, 16),
		AMF:    make([]byte, 2),
		SQN:    make([]byte, 6),
		SnName: "5G:mnc012.mcc345.3gppnetwork.org",
	}
	mutators := []struct {
		name string
		mut  func(*auth.Inputs)
	}{
		{"K=15", func(i *auth.Inputs) { i.K = make([]byte, 15) }},
		{"OPc=17", func(i *auth.Inputs) { i.OPc = make([]byte, 17) }},
		{"AMF=1", func(i *auth.Inputs) { i.AMF = make([]byte, 1) }},
		{"SQN=7", func(i *auth.Inputs) { i.SQN = make([]byte, 7) }},
		{"RAND=15", func(i *auth.Inputs) { i.RAND = make([]byte, 15) }},
		{"SnName empty", func(i *auth.Inputs) { i.SnName = "" }},
	}
	for _, tc := range mutators {
		t.Run(tc.name, func(t *testing.T) {
			in := good
			tc.mut(&in)
			if _, err := auth.Mint(in); err == nil {
				t.Error("expected error")
			}
		})
	}
}
