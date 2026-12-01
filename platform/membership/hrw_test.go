// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package membership

import (
	"fmt"
	"testing"
)

const shards = 64

func members(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("smf-%d", i)
	}
	return out
}

func assign(ms []string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = ownerOf(ms, i)
	}
	return out
}

// Every shard has exactly one owner, and every member agrees on it —
// the property the whole package rests on.
func TestOwnerIsTotalAndUnique(t *testing.T) {
	ms := members(5)
	for i := 0; i < shards; i++ {
		o := ownerOf(ms, i)
		if o == "" {
			t.Fatalf("shard %d has no owner", i)
		}
		found := false
		for _, m := range ms {
			if m == o {
				found = true
			}
		}
		if !found {
			t.Fatalf("shard %d owned by non-member %q", i, o)
		}
	}
}

func TestNoMembersOwnsNothing(t *testing.T) {
	if o := ownerOf(nil, 0); o != "" {
		t.Fatalf("empty set produced owner %q", o)
	}
}

// The reason for rendezvous over modulo. Removing one member of five
// must move only that member's shards; modulo would move ~80% of them.
func TestRemovalMovesOnlyTheDepartedMembersShards(t *testing.T) {
	before := assign(members(5), shards)
	after := assign(members(5)[:4], shards) // smf-4 leaves

	moved, shouldMove := 0, 0
	for i := range before {
		if before[i] == "smf-4" {
			shouldMove++
			if after[i] == "smf-4" {
				t.Fatalf("shard %d still owned by the departed member", i)
			}
			continue
		}
		if before[i] != after[i] {
			moved++
		}
	}
	if shouldMove == 0 {
		t.Fatal("test is vacuous: the departing member owned no shards")
	}
	if moved != 0 {
		t.Fatalf("%d shards moved that did not have to (departed member held %d)",
			moved, shouldMove)
	}
}

// A join is the same property in the other direction: shards move TO
// the newcomer and nowhere else.
func TestJoinOnlyTakesShards(t *testing.T) {
	before := assign(members(4), shards)
	after := assign(members(5), shards)
	for i := range before {
		if before[i] != after[i] && after[i] != "smf-4" {
			t.Fatalf("shard %d moved %s -> %s on a join", i, before[i], after[i])
		}
	}
}

// Not a fairness guarantee — a hash gives no such thing — but a check
// that no member is starved or hoarding, which would show up as one pod
// carrying the estate's timers.
func TestSpreadIsNotDegenerate(t *testing.T) {
	ms := members(4)
	count := map[string]int{}
	for i := 0; i < 4096; i++ {
		count[ownerOf(ms, i)]++
	}
	for _, m := range ms {
		if c := count[m]; c < 4096/8 {
			t.Fatalf("member %s holds only %d/4096 shards", m, c)
		}
	}
}

// Concatenation collisions: without the separator byte, ("smf-1", 2)
// and ("smf-12", ...) can hash identically. Guard the property rather
// than the implementation.
func TestSeparatorPreventsConcatenationCollision(t *testing.T) {
	if score("smf-1", 2) == score("smf-12", 0) {
		t.Fatal("member ID and shard index run together in the hash")
	}
}

func TestOwnerIsDeterministicRegardlessOfInputOrder(t *testing.T) {
	a := []string{"smf-0", "smf-1", "smf-2"}
	b := []string{"smf-2", "smf-0", "smf-1"}
	for i := 0; i < shards; i++ {
		if ownerOf(a, i) != ownerOf(b, i) {
			t.Fatalf("shard %d owner depends on slice order", i)
		}
	}
}
