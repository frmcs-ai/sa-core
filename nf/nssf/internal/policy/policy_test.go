// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package policy

import "testing"

// Local TS 23.003 V19.6.0 clause 28.4.2 defines an SST-only S-NSSAI and
// an SST+SD S-NSSAI as different encodings. Operator policy therefore must
// name the tester-provisioned SD exactly; matching only SST cannot authorize
// a subscribed SST+SD value.
func TestDecide_RequiresExactSubscribedSNSSAI(t *testing.T) {
	subscribed := []Snssai{{SST: 1, SD: "010203"}}

	sstOnly := &Policy{Default: []Snssai{{SST: 1}}}
	if _, err := sstOnly.Decide("00101", "000001", subscribed, subscribed); err == nil {
		t.Fatal("SST-only policy authorized a distinct SST+SD subscription")
	}

	exact := &Policy{Default: []Snssai{{SST: 1, SD: "010203"}}}
	got, err := exact.Decide("00101", "000001", subscribed, subscribed)
	if err != nil {
		t.Fatalf("exact S-NSSAI decision: %v", err)
	}
	if len(got.Allowed) != 1 || got.Allowed[0] != subscribed[0] {
		t.Fatalf("allowed = %+v, want %+v", got.Allowed, subscribed)
	}
}
