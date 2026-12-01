// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"testing"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
)

func loc(mcc, mnc, tac string) *common.UserLocation {
	return &common.UserLocation{
		NrLocation: &common.NrLocation{
			Tai: common.Tai{
				PlmnId: common.PlmnId{Mcc: mcc, Mnc: mnc},
				Tac:    tac,
			},
		},
	}
}

func TestTaiTokenMatchesTheServiceAreaFormat(t *testing.T) {
	// The format a UPF's ServiceArea is configured with:
	// "<mcc><mnc>-<tac>".
	if got := taiFromUELocation(loc("001", "01", "000001")); got != "00101-000001" {
		t.Fatalf("token = %q, want 00101-000001", got)
	}
	// 3-digit MNC concatenates the same way.
	if got := taiFromUELocation(loc("310", "260", "00a1b2")); got != "310260-00a1b2" {
		t.Fatalf("token = %q", got)
	}
}

// The TAC is hex and the spec pattern accepts either case. An operator
// writing "00A1" and a RAN sending "00a1" must not become a silent
// non-match that disables locality for every session in that TA.
func TestTaiTokenIsCaseNormalised(t *testing.T) {
	a := taiFromUELocation(loc("001", "01", "00A1B2"))
	b := taiFromUELocation(loc("001", "01", "00a1b2"))
	if a != b {
		t.Fatalf("case changed the token: %q vs %q", a, b)
	}
}

// "" means no locality preference — exactly the behaviour that existed
// before the IE did. A partially-decoded TAI must take that path
// rather than produce a token that matches nothing.
func TestIncompleteLocationYieldsNoPreference(t *testing.T) {
	cases := map[string]*common.UserLocation{
		"nil":              nil,
		"no nrLocation":    {},
		"no mcc":           loc("", "01", "000001"),
		"no mnc":           loc("001", "", "000001"),
		"no tac":           loc("001", "01", ""),
		"nothing at all":   {NrLocation: &common.NrLocation{}},
		"empty everything": loc("", "", ""),
	}
	for name, in := range cases {
		if got := taiFromUELocation(in); got != "" {
			t.Errorf("%s: token = %q, want \"\"", name, got)
		}
	}
}
