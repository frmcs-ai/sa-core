// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"fmt"
	"strings"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
)

func TestParsePLMNSupportListExactMapping(t *testing.T) {
	got, err := parsePLMNSupportList(`[
		{"plmn":"00f110","snssais":[{"sst":0},{"sst":1,"sd":"010203"}]},
		{"plmn":"130062","snssais":[{"sst":255,"sd":"ABCDEF"}]}
	]`)
	if err != nil {
		t.Fatalf("parsePLMNSupportList: %v", err)
	}
	if len(got) != 2 || fmt.Sprintf("%x", got[0].PLMN) != "00f110" || fmt.Sprintf("%x", got[1].PLMN) != "130062" {
		t.Fatalf("PLMN mapping = %+v", got)
	}
	if len(got[0].SNSSAIs) != 2 || got[0].SNSSAIs[0].SST != 0 || got[0].SNSSAIs[0].SD != nil || got[0].SNSSAIs[1].SST != 1 || fmt.Sprintf("%x", got[0].SNSSAIs[1].SD) != "010203" {
		t.Fatalf("first PLMN S-NSSAI mapping = %+v", got[0].SNSSAIs)
	}
	if len(got[1].SNSSAIs) != 1 || got[1].SNSSAIs[0].SST != 255 || fmt.Sprintf("%x", got[1].SNSSAIs[0].SD) != "abcdef" {
		t.Fatalf("second PLMN S-NSSAI mapping = %+v", got[1].SNSSAIs)
	}
}

func TestParsePLMNSupportListRejectsIncompleteOrAmbiguousConfiguration(t *testing.T) {
	tests := map[string]string{
		"empty array":        `[]`,
		"unknown field":      `[{"plmn":"00f110","snssais":[{"sst":1}],"default":true}]`,
		"trailing value":     `[{"plmn":"00f110","snssais":[{"sst":1}]}] {}`,
		"short PLMN":         `[{"plmn":"00f1","snssais":[{"sst":1}]}]`,
		"duplicate PLMN":     `[{"plmn":"00f110","snssais":[{"sst":1}]},{"plmn":"00F110","snssais":[{"sst":2}]}]`,
		"empty slice list":   `[{"plmn":"00f110","snssais":[]}]`,
		"SST outside octet":  `[{"plmn":"00f110","snssais":[{"sst":256}]}]`,
		"short SD":           `[{"plmn":"00f110","snssais":[{"sst":1,"sd":"0102"}]}]`,
		"reserved absent SD": `[{"plmn":"00f110","snssais":[{"sst":1,"sd":"FFFFFF"}]}]`,
		"duplicate S-NSSAI":  `[{"plmn":"00f110","snssais":[{"sst":1,"sd":"010203"},{"sst":1,"sd":"010203"}]}]`,
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := parsePLMNSupportList(raw); err == nil {
				t.Fatal("invalid PLMN support configuration was accepted")
			}
		})
	}
}

func TestParsePLMNSupportListUsesGeneratedASN1Bounds(t *testing.T) {
	entry := `{"plmn":"%06x","snssais":[{"sst":1}]}`
	plmns := make([]string, genngap.MaxnoofPLMNs+1)
	for index := range plmns {
		plmns[index] = fmt.Sprintf(entry, index+1)
	}
	if _, err := parsePLMNSupportList("[" + strings.Join(plmns, ",") + "]"); err == nil {
		t.Fatal("PLMN list above generated maxnoofPLMNs was accepted")
	}

	slices := make([]string, genngap.MaxnoofSliceItems+1)
	for index := range slices {
		slices[index] = fmt.Sprintf(`{"sst":1,"sd":"%06x"}`, index)
	}
	raw := `[{"plmn":"00f110","snssais":[` + strings.Join(slices, ",") + `]}]`
	if _, err := parsePLMNSupportList(raw); err == nil {
		t.Fatal("S-NSSAI list above generated maxnoofSliceItems was accepted")
	}
}
