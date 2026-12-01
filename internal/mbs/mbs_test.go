// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package mbs

import (
	"bytes"
	"testing"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
)

var testPLMN = common.PlmnId{Mcc: "001", Mnc: "01"}

// TestTMGIEncode pins the 6-octet TMGI wire form (TS 23.003 §15.2):
// 3 octets service id then the 3-octet BCD PLMN. For MCC=001 MNC=01
// the PLMN BCD is 00 F1 10 (TS 24.008 §10.5.1.13, MNC digit 3 = F).
func TestTMGIEncode(t *testing.T) {
	tmgi := TMGI{ServiceID: 0x0A0B0C, PLMN: testPLMN}
	got, err := tmgi.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := []byte{0x0A, 0x0B, 0x0C, 0x00, 0xF1, 0x10}
	if !bytes.Equal(got, want) {
		t.Fatalf("TMGI = % X, want % X", got, want)
	}
	if s := tmgi.String(); s != "TMGI-0A0B0C@00101" {
		t.Fatalf("String = %q, want TMGI-0A0B0C@00101", s)
	}

	// 3-digit MNC packs digit 3 into the high nibble of octet 2.
	tmgi3 := TMGI{ServiceID: 1, PLMN: common.PlmnId{Mcc: "310", Mnc: "260"}}
	got, err = tmgi3.Encode()
	if err != nil {
		t.Fatalf("Encode 3-digit MNC: %v", err)
	}
	want = []byte{0x00, 0x00, 0x01, 0x13, 0x00, 0x62}
	if !bytes.Equal(got, want) {
		t.Fatalf("TMGI(310/260) = % X, want % X", got, want)
	}
}

// TestAllocatorLifecycle — allocate distinct TMGIs, exhaust the range,
// release, and reuse.
func TestAllocatorLifecycle(t *testing.T) {
	a, err := NewAllocator(testPLMN, 0x100, 0x102) // 3 TMGIs
	if err != nil {
		t.Fatalf("NewAllocator: %v", err)
	}
	seen := map[uint32]bool{}
	var got []TMGI
	for i := 0; i < 3; i++ {
		tm, err := a.Allocate()
		if err != nil {
			t.Fatalf("Allocate #%d: %v", i, err)
		}
		if seen[tm.ServiceID] {
			t.Fatalf("duplicate TMGI service id %06X", tm.ServiceID)
		}
		seen[tm.ServiceID] = true
		got = append(got, tm)
	}
	if a.InUse() != 3 {
		t.Fatalf("InUse = %d, want 3", a.InUse())
	}
	if _, err := a.Allocate(); err == nil {
		t.Fatalf("Allocate on exhausted range must error")
	}

	// Release one, allocate again → range not exhausted.
	a.Release(got[1])
	if a.InUse() != 2 {
		t.Fatalf("InUse after release = %d, want 2", a.InUse())
	}
	if _, err := a.Allocate(); err != nil {
		t.Fatalf("Allocate after release: %v", err)
	}

	// Cross-PLMN release/reserve is a no-op.
	other := TMGI{ServiceID: 0x100, PLMN: common.PlmnId{Mcc: "999", Mnc: "99"}}
	a.Release(other)
	if a.InUse() != 3 {
		t.Fatalf("cross-PLMN release changed InUse to %d, want 3", a.InUse())
	}
}

// TestAllocatorReserve — recovery rebuilds the in-use set so a fresh
// Allocate never collides with a persisted TMGI.
func TestAllocatorReserve(t *testing.T) {
	a, _ := NewAllocator(testPLMN, 0x200, 0x2FF)
	a.Reserve(TMGI{ServiceID: 0x200, PLMN: testPLMN})
	a.Reserve(TMGI{ServiceID: 0x201, PLMN: testPLMN})
	if a.InUse() != 2 {
		t.Fatalf("InUse after reserve = %d, want 2", a.InUse())
	}
	for i := 0; i < 3; i++ {
		tm, err := a.Allocate()
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		if tm.ServiceID == 0x200 || tm.ServiceID == 0x201 {
			t.Fatalf("Allocate handed out a reserved TMGI %06X", tm.ServiceID)
		}
	}
}

// TestSessionLifecycle — the MBS session advances one step at a time
// and rejects skips/reversals (TS 23.247 §7.1.1).
func TestSessionLifecycle(t *testing.T) {
	s := NewSession(TMGI{ServiceID: 0x300, PLMN: testPLMN}, "mbs-group-fire", 65)
	if s.State != StateCreated || s.FiveQI != 65 {
		t.Fatalf("NewSession = %+v, want created/5QI 65", s)
	}
	if err := s.Advance(StateActive); err == nil {
		t.Fatalf("skipping created → active must be rejected")
	}
	for _, st := range []State{StateConfigured, StateActive, StateReleased} {
		if err := s.Advance(st); err != nil {
			t.Fatalf("Advance to %s: %v", st, err)
		}
	}
	if err := s.Advance(StateConfigured); err == nil {
		t.Fatalf("backwards transition must be rejected")
	}
}
