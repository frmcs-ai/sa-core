// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAmDataJSONStandardShapeRoundTrip(t *testing.T) {
	raw := []byte(`{"subscribedUeAmbr":{"uplink":"100 Mbps","downlink":"500 Mbps"},"nssai":{"defaultSingleNssais":[{"sst":1}],"singleNssais":[{"sst":1,"sd":"010203"}]}}`)
	var got AmData
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.UeAmbrUplink != "100 Mbps" || got.UeAmbrDownlink != "500 Mbps" {
		t.Fatalf("UE-AMBR = %q/%q", got.UeAmbrUplink, got.UeAmbrDownlink)
	}
	if len(got.DefaultSnssais) != 1 || len(got.Snssais) != 1 || got.Snssais[0].Sd != "010203" {
		t.Fatalf("NSSAI = %+v/%+v", got.DefaultSnssais, got.Snssais)
	}
	out, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{"subscribedUeAmbr", "defaultSingleNssais", "singleNssais"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("wire JSON %s missing %q", out, want)
		}
	}
}
