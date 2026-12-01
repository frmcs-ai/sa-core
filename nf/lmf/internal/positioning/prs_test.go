// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package positioning

import "testing"

func TestNewPRSResource_ValidPassThrough(t *testing.T) {
	p := NewPRSResource("gnbA", 1, 0, 20, 52, 6, 2)
	if p.PeriodicityMS != 20 || p.NumRB != 52 || p.NumSymbols != 6 || p.CombSize != 2 {
		t.Errorf("valid params were altered: %+v", p)
	}
	if p.SequenceID < 0 || p.SequenceID > 4095 {
		t.Errorf("sequenceID %d out of range 0..4095", p.SequenceID)
	}
}

func TestNewPRSResource_ClampsInvalid(t *testing.T) {
	// Bogus periodicity/comb/symbols → safe defaults (20/2/2); numRB
	// clamped to [24,272].
	p := NewPRSResource("gnbA", 1, 0, 999 /*bad period*/, 5000 /*>272*/, 5 /*bad sym*/, 7 /*bad comb*/)
	if p.PeriodicityMS != 20 {
		t.Errorf("bad periodicity → %d, want default 20", p.PeriodicityMS)
	}
	if p.CombSize != 2 {
		t.Errorf("bad comb → %d, want default 2", p.CombSize)
	}
	if p.NumSymbols != 2 {
		t.Errorf("bad symbols → %d, want default 2", p.NumSymbols)
	}
	if p.NumRB != 272 {
		t.Errorf("numRB 5000 → %d, want clamp 272", p.NumRB)
	}

	if lo := NewPRSResource("g", 1, 0, 20, 1 /*<24*/, 2, 2); lo.NumRB != 24 {
		t.Errorf("numRB 1 → %d, want clamp 24", lo.NumRB)
	}
}

func TestNewPRSResource_CombSymbolInvariant(t *testing.T) {
	// K_PRS·L_PRS ≤ 12 (§7.4.1.7.3): comb 6 with 12 symbols is 72 > 12,
	// so NumSymbols shrinks to 12/6 = 2.
	p := NewPRSResource("gnbA", 1, 0, 20, 52, 12, 6)
	if p.NumSymbols*p.CombSize > 12 {
		t.Errorf("K_PRS·L_PRS invariant violated: %d·%d", p.CombSize, p.NumSymbols)
	}
	if p.NumSymbols != 2 {
		t.Errorf("expected NumSymbols shrunk to 2, got %d", p.NumSymbols)
	}
}

func TestNewPRSResource_SequenceIDDeterministic(t *testing.T) {
	a := NewPRSResource("gnbA", 3, 0, 20, 52, 2, 2)
	b := NewPRSResource("gnbA", 3, 0, 20, 52, 2, 2)
	if a.SequenceID != b.SequenceID {
		t.Errorf("sequenceID not deterministic: %d vs %d", a.SequenceID, b.SequenceID)
	}
	// Different gNB → (almost certainly) different sequence id.
	if c := NewPRSResource("gnbB", 3, 0, 20, 52, 2, 2); c.SequenceID == a.SequenceID {
		t.Logf("note: gnbA and gnbB collided on sequenceID %d (mod 4096)", a.SequenceID)
	}
}

func TestRegistry_PRSResources(t *testing.T) {
	reg := NewRegistry([]GnbSite{{ID: "gnbA"}})
	if got := reg.PRSResources("gnbA"); got != nil {
		t.Errorf("expected no PRS before SetPRS, got %v", got)
	}
	reg.SetPRS([]PRSResource{
		NewPRSResource("gnbA", 1, 0, 20, 52, 2, 2),
		NewPRSResource("gnbA", 2, 0, 40, 52, 2, 4),
		NewPRSResource("gnbB", 1, 0, 20, 24, 2, 2),
	})
	if got := reg.PRSResources("gnbA"); len(got) != 2 {
		t.Errorf("gnbA PRS = %d, want 2", len(got))
	}
	if got := reg.PRSResources("gnbB"); len(got) != 1 {
		t.Errorf("gnbB PRS = %d, want 1", len(got))
	}
	if got := reg.PRSResources("unknown"); got != nil {
		t.Errorf("unknown gNB PRS = %v, want nil", got)
	}
}
