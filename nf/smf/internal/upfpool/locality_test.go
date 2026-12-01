// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package upfpool

import "testing"

func upf(id, area string) *UPF {
	u := &UPF{ID: id, Name: id}
	if area != "" {
		u.ServiceArea = []string{area}
	}
	return u
}

func fill(us ...*UPF) *Pool {
	p := New()
	for _, u := range us {
		p.Put(u)
	}
	return p
}

// The point of the change: a UE in a TAI that one UPF claims gets that
// UPF, not a round-robin pick that might be on another continent.
func TestSelectAt_PrefersTheLocalAnchor(t *testing.T) {
	p := fill(upf("far", "00101-0002"), upf("near", "00101-0001"))
	for i := 0; i < 20; i++ {
		got, err := p.SelectAt("internet", "", "00101-0001")
		if err != nil {
			t.Fatalf("SelectAt: %v", err)
		}
		if got.ID != "near" {
			t.Fatalf("selected %q, want the UPF serving this TAI", got.ID)
		}
	}
}

// Locality is a PREFERENCE, not a filter. A UE in a TAI nobody claims
// must still get a session — refusing would turn a topology gap into an
// outage.
func TestSelectAt_UnclaimedTAIStillGetsAnAnchor(t *testing.T) {
	p := fill(upf("a", "00101-0001"), upf("b", "00101-0002"))
	got, err := p.SelectAt("internet", "", "00101-9999")
	if err != nil {
		t.Fatalf("an unclaimed TAI must not fail selection: %v", err)
	}
	if got == nil {
		t.Fatal("nil UPF with no error")
	}
}

// A UPF with NO service area means "anywhere". It must not out-rank one
// that explicitly claims the TAI, or configuring locality on part of a
// fleet would be defeated by the part that has none.
func TestSelectAt_ExplicitClaimBeatsServesAnywhere(t *testing.T) {
	p := fill(upf("anywhere", ""), upf("claims", "00101-0001"))
	for i := 0; i < 20; i++ {
		got, _ := p.SelectAt("internet", "", "00101-0001")
		if got.ID != "claims" {
			t.Fatalf("selected %q, want the UPF that explicitly claims the TAI", got.ID)
		}
	}
}

// No TAI (the current caller, until CreateSMContext carries
// ueLocation) must behave exactly as it always did: round-robin the
// best priority tier.
func TestSelectAt_NoTAIIsTheLegacyBehaviour(t *testing.T) {
	p := fill(upf("a", "00101-0001"), upf("b", "00101-0002"))
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		got, err := p.SelectAt("internet", "", "")
		if err != nil {
			t.Fatalf("SelectAt: %v", err)
		}
		seen[got.ID] = true
	}
	if len(seen) != 2 {
		t.Fatalf("without a TAI selection must still spread; saw %v", seen)
	}
}

// Select and SelectAt("") must be the same call. If they drifted, the
// locality work would silently change existing deployments.
func TestSelect_IsSelectAtWithNoTAI(t *testing.T) {
	p := fill(upf("a", ""), upf("b", ""))
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		got, err := p.Select("internet", "")
		if err != nil {
			t.Fatalf("Select: %v", err)
		}
		seen[got.ID] = true
	}
	if len(seen) != 2 {
		t.Fatalf("Select must still round-robin; saw %v", seen)
	}
}

// Priority still wins WITHIN the local set — locality narrows the
// candidates, it does not replace the ordering rules.
func TestSelectAt_PriorityStillAppliesWithinTheLocalSet(t *testing.T) {
	hi := upf("hi", "00101-0001")
	hi.Priority = 1
	lo := upf("lo", "00101-0001")
	lo.Priority = 10
	p := fill(lo, hi)

	for i := 0; i < 10; i++ {
		got, _ := p.SelectAt("internet", "", "00101-0001")
		if got.ID != "hi" {
			t.Fatalf("selected %q, want the lower-priority-number local UPF", got.ID)
		}
	}
}

// DNN/slice remain hard filters. Locality must not smuggle in a UPF
// that does not serve the DNN.
func TestSelectAt_DNNIsStillAHardFilter(t *testing.T) {
	local := upf("local", "00101-0001")
	local.DNNs = []string{"ims"}
	p := fill(local)
	if _, err := p.SelectAt("internet", "", "00101-0001"); err == nil {
		t.Fatal("a local UPF that does not serve the DNN must not be selected")
	}
}

func TestServesTAI_EmptyAreaServesEverywhere(t *testing.T) {
	if !upf("x", "").ServesTAI("00101-0001") {
		t.Fatal("an empty service area must serve everywhere")
	}
	if !upf("x", "00101-0001").ServesTAI("") {
		t.Fatal("an empty TAI must not exclude anything")
	}
}
