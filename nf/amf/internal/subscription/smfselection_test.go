// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package subscription

import "testing"

func TestSelectDNNUsesOnlySubscriptionData(t *testing.T) {
	slice := SNSSAI{SST: 1, SD: "010203"}
	data := SMFSelectionData{DNNsBySNSSAI: map[SNSSAI][]DNNInfo{
		slice: {{DNN: "configured.example", Default: true}, {DNN: "ims"}},
	}}
	for name, values := range map[string][2]string{
		"default":    {"", "configured.example"},
		"subscribed": {"ims", "ims"},
	} {
		t.Run(name, func(t *testing.T) {
			requested, want := values[0], values[1]
			got, err := data.SelectDNN(slice, requested)
			if err != nil || got != want {
				t.Fatalf("SelectDNN(%q) = %q, %v; want %q", requested, got, err, want)
			}
		})
	}
	for name, test := range map[string]struct {
		data      SMFSelectionData
		requested string
	}{
		"unknown slice": {data, ""},
		"unsubscribed": {SMFSelectionData{DNNsBySNSSAI: map[SNSSAI][]DNNInfo{
			slice: {{DNN: "configured.example", Default: true}},
		}}, "other.example"},
		"no default": {SMFSelectionData{DNNsBySNSSAI: map[SNSSAI][]DNNInfo{
			{SST: 2}: {{DNN: "configured.example"}},
		}}, ""},
		"ambiguous default": {SMFSelectionData{DNNsBySNSSAI: map[SNSSAI][]DNNInfo{
			{SST: 2}: {{DNN: "a.example", Default: true}, {DNN: "b.example", Default: true}},
		}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			data, requested := test.data, test.requested
			selectedSlice := slice
			if name == "no default" || name == "ambiguous default" {
				selectedSlice = SNSSAI{SST: 2}
			}
			if name == "unknown slice" {
				selectedSlice = SNSSAI{SST: 3}
			}
			if got, err := data.SelectDNN(selectedSlice, requested); err == nil {
				t.Fatalf("SelectDNN = %q, want error", got)
			}
		})
	}
}
