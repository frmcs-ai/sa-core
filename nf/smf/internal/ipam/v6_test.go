// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ipam

import (
	"net/netip"
	"testing"
)

// These tests need no database: addr()/New() are pure. That matters,
// because the ipam tests that DO need Docker get skipped, and an
// earlier IPAM change shipped broken behind exactly that skip.

func mustAlloc(t *testing.T, cidr string, allocBits int) *Allocator {
	t.Helper()
	a, err := NewWithAllocBits(nil, cidr, allocBits)
	if err != nil {
		t.Fatalf("NewWithAllocBits(%q, %d): %v", cidr, allocBits, err)
	}
	return a
}

// IPv4 must be BYTE-IDENTICAL to the pre-IPv6 allocator. An existing
// deployment's free list is a table of indices; if index→address moved
// even by one, every live session's recorded index would resolve to a
// different address than the UPF was programmed with.
func TestIPv4_UnchangedByTheV6Work(t *testing.T) {
	a := mustAlloc(t, "10.45.0.0/16", 0)
	if got, want := a.PrefixLen(), 32; got != want {
		t.Fatalf("IPv4 PrefixLen = %d, want %d (a single address)", got, want)
	}
	if got, want := a.Capacity(), 65534; got != want {
		t.Fatalf("capacity = %d, want %d (hosts-2, network+broadcast reserved)", got, want)
	}
	for _, tc := range []struct {
		index int
		want  string
	}{
		{1, "10.45.0.1"},
		{2, "10.45.0.2"},
		{255, "10.45.0.255"},
		{256, "10.45.1.0"},
		{65534, "10.45.255.254"},
	} {
		if got := a.addr(tc.index).String(); got != tc.want {
			t.Errorf("addr(%d) = %s, want %s", tc.index, got, tc.want)
		}
	}
}

// THE BUG THIS GUARDS: for a /64 allocation, index 1 must be
// base + 2^64, not base + 1. Adding the index to the low word would put
// every session inside the SAME /64 while each UE believes it owns the
// whole prefix — two UEs with overlapping address space and no error
// anywhere.
func TestIPv6_IndexSelectsAPrefixNotAnAddress(t *testing.T) {
	a := mustAlloc(t, "2001:db8:a000::/48", 0)
	if got, want := a.PrefixLen(), 64; got != want {
		t.Fatalf("IPv6 PrefixLen = %d, want %d (TS 23.501 §5.8.2.2.2)", got, want)
	}
	for _, tc := range []struct {
		index int
		want  string
	}{
		{0, "2001:db8:a000::"},
		{1, "2001:db8:a000:1::"},
		{2, "2001:db8:a000:2::"},
		{255, "2001:db8:a000:ff::"},
		{65535, "2001:db8:a000:ffff::"},
	} {
		if got := a.addr(tc.index).String(); got != tc.want {
			t.Errorf("addr(%d) = %s, want %s", tc.index, got, tc.want)
		}
	}
}

// Every allocated prefix must be disjoint from every other. This is the
// property that actually matters — the table above pins specific
// values, this pins the invariant across a range.
func TestIPv6_AllocatedPrefixesDoNotOverlap(t *testing.T) {
	a := mustAlloc(t, "2001:db8:a000::/48", 0)
	seen := map[netip.Prefix]int{}
	for i := 0; i < 4096; i++ {
		p := netip.PrefixFrom(a.addr(i), a.PrefixLen())
		if prev, dup := seen[p]; dup {
			t.Fatalf("index %d and %d both got %s", prev, i, p)
		}
		seen[p] = i
		// And each address must actually be the base of its own prefix,
		// not an address somewhere inside a neighbour's.
		if p.Masked() != p {
			t.Fatalf("index %d gave %s, which is not a prefix base", i, p)
		}
	}
}

// A carry out of the low 64 bits must propagate. With a /128 allocation
// (single addresses) crossing the 2^64 boundary is reachable, and a
// missing carry would silently wrap to the start of the pool and hand
// out an address that is already in use.
func TestIPv6_CarryPropagatesAcrossTheWordBoundary(t *testing.T) {
	// A /128 pool, so Masked() keeps the host bits — with a shorter
	// prefix the low word would be zeroed and the boundary never
	// reached. (The first version of this test used a /64 and so tested
	// nothing: masking had already cleared the all-ones low word.)
	a := mustAlloc(t, "2001:db8::ffff:ffff:ffff:ffff/128", 128)
	// Low word is all-ones; +1 must carry into the high word rather
	// than wrapping to the start of the pool and re-issuing an address
	// that is already in use.
	if got, want := a.addr(1).String(), "2001:db8:0:1::"; got != want {
		t.Fatalf("addr(1) across the 2^64 boundary = %s, want %s", got, want)
	}
}

// A single-address IPv6 pool (/128 allocations) still works — some
// deployments hand out addresses rather than prefixes.
func TestIPv6_SingleAddressAllocation(t *testing.T) {
	a := mustAlloc(t, "2001:db8::/120", 128)
	if got, want := a.addr(5).String(), "2001:db8::5"; got != want {
		t.Fatalf("addr(5) = %s, want %s", got, want)
	}
}

// Capacity must SATURATE rather than overflow. A /32 pool of /64s is
// 2^32 prefixes and a /0 would be 2^64 — computing that into an int and
// materialising it as free-list rows is not a thing that can happen, so
// the window is capped.
func TestCapacity_SaturatesForHugePools(t *testing.T) {
	for _, cidr := range []string{"2001:db8::/32", "2001:db8::/48"} {
		a := mustAlloc(t, cidr, 0)
		if a.Capacity() <= 0 {
			t.Fatalf("%s: capacity = %d, must be positive", cidr, a.Capacity())
		}
		if a.Capacity() > MaxPoolIndices {
			t.Fatalf("%s: capacity = %d exceeds the seeding window %d",
				cidr, a.Capacity(), MaxPoolIndices)
		}
	}
	// A /48 of /64s is exactly 65,536 — under the cap, so it is the
	// pool that bounds, not the window.
	if got := mustAlloc(t, "2001:db8:a000::/48", 0).Capacity(); got != 65536 {
		t.Fatalf("/48 capacity = %d, want 65536 (the pool, not the cap)", got)
	}
	// A /32 of /64s is 2^32, far over the cap, so the window bounds.
	if got := mustAlloc(t, "2001:db8::/32", 0).Capacity(); got != MaxPoolIndices {
		t.Fatalf("/32 capacity = %d, want the %d window", got, MaxPoolIndices)
	}
}

// A per-UE prefix that is not inside the pool is a configuration error
// and must be refused at construction, not discovered as overlapping
// allocations later.
func TestNew_RejectsAPrefixOutsideThePool(t *testing.T) {
	if _, err := NewWithAllocBits(nil, "2001:db8:a000::/48", 32); err == nil {
		t.Fatal("a /32 per-UE prefix from a /48 pool must be rejected")
	}
	if _, err := NewWithAllocBits(nil, "2001:db8:a000::/48", 200); err == nil {
		t.Fatal("a per-UE prefix longer than the address must be rejected")
	}
}

// The IPv4 guardrails survive.
func TestNew_StillRejectsTinyIPv4Pools(t *testing.T) {
	if _, err := New(nil, "10.0.0.0/31"); err == nil {
		t.Fatal("a /31 IPv4 pool must still be rejected")
	}
}
