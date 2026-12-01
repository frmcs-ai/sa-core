// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
)

func TestPDUSessionSNSSAIUsesRegistrationAllowedSlice(t *testing.T) {
	u := &UECtx{AllowedNssaiJSON: `{"allowedNssaiList":[{"accessType":"3GPP_ACCESS","allowedSnssaiList":[{"allowedSnssai":{"sst":1,"sd":"000001"}}]}]}`}
	got, err := pduSessionSNSSAI(u, nil)
	if err != nil {
		t.Fatalf("pduSessionSNSSAI: %v", err)
	}
	if got.Sst != 1 || got.Sd == nil || *got.Sd != "000001" {
		t.Fatalf("selected S-NSSAI = %+v, want SST=1 SD=000001", got)
	}
}

func TestPDUSessionSNSSAIFailsClosedWithoutAuthorizedSlice(t *testing.T) {
	if _, err := pduSessionSNSSAI(&UECtx{}, nil); err == nil {
		t.Fatal("pduSessionSNSSAI accepted an absent S-NSSAI")
	}
}

func TestPDUSessionSNSSAIRequiresExactRegistrationAuthorization(t *testing.T) {
	u := &UECtx{AllowedNssaiJSON: `{"allowedNssaiList":[
		{"accessType":"NON_3GPP_ACCESS","allowedSnssaiList":[{"allowedSnssai":{"sst":2}}]},
		{"accessType":"3GPP_ACCESS","allowedSnssaiList":[{"allowedSnssai":{"sst":1,"sd":"010203"}}]}
	]}`}
	got, err := pduSessionSNSSAI(u, &nas.SNSSAI{Value: []byte{1, 1, 2, 3}})
	if err != nil || got.Sd == nil || *got.Sd != "010203" {
		t.Fatalf("authorized selection = %+v, %v", got, err)
	}
	for name, requested := range map[string]*nas.SNSSAI{
		"different SD":        {Value: []byte{1, 1, 2, 4}},
		"non-3GPP slice":      {Value: []byte{2}},
		"malformed IE length": {Value: []byte{1, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			if selected, err := pduSessionSNSSAI(u, requested); err == nil {
				t.Fatalf("selected unauthorized S-NSSAI %+v", selected)
			}
		})
	}
}
