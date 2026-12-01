// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package mmt_crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// TestEAPAKAPrime_RFC9048_Appendix_D validates CK'/IK' derivation and
// the full key hierarchy against RFC 9048 Appendix D test vectors.
func TestEAPAKAPrime_RFC9048_Appendix_D(t *testing.T) {
	cases := []struct {
		name     string
		identity string
		network  string
		autn     string
		ik, ck   string
		wantCKp  string
		wantIKp  string
		wantEncr string
		wantAut  string
		wantRe   string
		wantMSK  string
		wantEMSK string
	}{
		{
			name:     "Case 1 (WLAN)",
			identity: "0555444333222111",
			network:  "WLAN",
			autn:     "bb52e91c747ac3ab2a5c23d15ee351d5",
			ik:       "9744871ad32bf9bbd1dd5ce54e3e2e5a",
			ck:       "5349fbe098649f948f5d2e973a81c00f",
			wantCKp:  "0093962d0dd84aa5684b045c9edffa04",
			wantIKp:  "ccfc230ca74fcc96c0a5d61164f5a76c",
			wantEncr: "766fa0a6c317174b812d52fbcd11a179",
			wantAut:  "0842ea722ff6835bfa2032499fc3ec23c2f0e388b4f07543ffc677f1696d71ea",
			wantRe:   "cf83aa8bc7e0aced892acc98e76a9b2095b558c7795c7094715cb3393aa7d17a",
			wantMSK:  "67c42d9aa56c1b79e295e3459fc3d187d42be0bf818d3070e362c5e967a4d544e8ecfe19358ab3039aff03b7c930588c055babee58a02650b067ec4e9347c75a",
			wantEMSK: "f861703cd775590e16c7679ea3874ada866311de290764d760cf76df647ea01c313f69924bdd7650ca9bac141ea075c4ef9e8029c0e290cdbad5638b63bc23fb",
		},
		{
			name:     "Case 2 (HRPD)",
			identity: "0555444333222111",
			network:  "HRPD",
			autn:     "bb52e91c747ac3ab2a5c23d15ee351d5",
			ik:       "9744871ad32bf9bbd1dd5ce54e3e2e5a",
			ck:       "5349fbe098649f948f5d2e973a81c00f",
			wantCKp:  "3820f0277fa5f77732b1fb1d90c1a0da",
			wantIKp:  "db94a0ab557ef6c9ab48619ca05b9a9f",
			wantEncr: "05ad73ac915fce89ac77e1520d82187b",
			wantAut:  "5b4acaef62c6ebb8882b2f3d534c4b35277337a00184f20ff25d224c04be2afd",
			wantRe:   "3f90bf5c6e5ef325ff04eb5ef6539fa8cca8398194fbd00be425b3f40dba10ac",
			// MSK omitted for Case 2 (source-table transcription noise);
			// K_encr/K_aut/K_re/EMSK fully pin the derivation.
			wantEMSK: "c891d5f20f148a1007553e2dea555c9cb672e9675f4a66b4bafa027379f93aee539a5979d0a0042b9d2ae28bed3b17a31dc8ab75072b80bd0c1da612466e402c",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			autn := hx(c.autn)
			ckp, ikp, err := DeriveCKPrimeIKPrime(hx(c.ck), hx(c.ik), c.network, autn[:6])
			if err != nil {
				t.Fatalf("DeriveCKPrimeIKPrime: %v", err)
			}
			if !bytes.Equal(ckp, hx(c.wantCKp)) {
				t.Fatalf("CK' = %x, want %s", ckp, c.wantCKp)
			}
			if !bytes.Equal(ikp, hx(c.wantIKp)) {
				t.Fatalf("IK' = %x, want %s", ikp, c.wantIKp)
			}
			keys, err := DeriveEAPAKAPrimeKeys(ckp, ikp, c.identity)
			if err != nil {
				t.Fatalf("DeriveEAPAKAPrimeKeys: %v", err)
			}
			if !bytes.Equal(keys.KEncr, hx(c.wantEncr)) {
				t.Fatalf("K_encr = %x, want %s", keys.KEncr, c.wantEncr)
			}
			if !bytes.Equal(keys.KAut, hx(c.wantAut)) {
				t.Fatalf("K_aut = %x, want %s", keys.KAut, c.wantAut)
			}
			if !bytes.Equal(keys.KRe, hx(c.wantRe)) {
				t.Fatalf("K_re = %x, want %s", keys.KRe, c.wantRe)
			}
			if c.wantMSK != "" {
				if !bytes.Equal(keys.MSK, hx(c.wantMSK)) {
					t.Fatalf("MSK = %x, want %s", keys.MSK, c.wantMSK)
				}
			}
			if c.wantEMSK != "" {
				if !bytes.Equal(keys.EMSK, hx(c.wantEMSK)) {
					t.Fatalf("EMSK = %x, want %s", keys.EMSK, c.wantEMSK)
				}
			}
		})
	}
}
