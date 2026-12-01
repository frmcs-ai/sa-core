// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package membership

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"go.etcd.io/etcd/api/v3/mvccpb"
)

// newForTest builds a Set without an etcd client. Everything below
// exercises apply/Owns — the part that is on the fire path — which is
// deliberately free of I/O so it can be tested without a cluster.
func newForTest(id string, n int) *Set {
	s := &Set{
		cfg: Config{ID: id, Prefix: "/mmt/membership/smf", Shards: n,
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	s.view.Store(&view{owned: make([]bool, n)})
	return s
}

func TestUnstartedSetOwnsNothing(t *testing.T) {
	s := newForTest("smf-0", shards)
	for i := 0; i < shards; i++ {
		if s.Owns(i) {
			t.Fatalf("shard %d owned before registration", i)
		}
	}
}

// The partition case the package exists for: the pod is alive, its
// lease is gone, a peer has taken its shards. It must stop firing.
func TestSessionLossDropsAllOwnership(t *testing.T) {
	s := newForTest("smf-0", shards)
	s.apply(context.Background(), []string{"smf-0", "smf-1"})
	if s.OwnedShards() == 0 {
		t.Fatal("test is vacuous: owned nothing to begin with")
	}

	// Already-expired lease: watchSession takes that branch and
	// returns, so the assertion needs no sleep and cannot flake.
	done := make(chan struct{})
	close(done)
	s.watchSession(context.Background(), fakeSession{done})

	if s.OwnedShards() != 0 {
		t.Fatalf("still owns %d shards after lease loss", s.OwnedShards())
	}
	for i := 0; i < shards; i++ {
		if s.Owns(i) {
			t.Fatalf("shard %d still owned after lease loss", i)
		}
	}
}

type fakeSession struct{ ch chan struct{} }

func (f fakeSession) Done() <-chan struct{} { return f.ch }

// Together the members of a set must cover every shard exactly once —
// no gap (a timer nobody fires) and no overlap (a timer fired twice).
func TestSetPartitionsShardsWithoutGapOrOverlap(t *testing.T) {
	ids := members(4)
	sets := make([]*Set, len(ids))
	for i, id := range ids {
		sets[i] = newForTest(id, shards)
		sets[i].apply(context.Background(), append([]string(nil), ids...))
	}
	for sh := 0; sh < shards; sh++ {
		owners := 0
		for _, s := range sets {
			if s.Owns(sh) {
				owners++
			}
		}
		if owners != 1 {
			t.Fatalf("shard %d has %d owners, want exactly 1", sh, owners)
		}
	}
}

func TestOnChangeFiresOnChangeOnly(t *testing.T) {
	s := newForTest("smf-0", shards)
	n := 0
	s.OnChange(func(context.Context) { n++ })

	s.apply(context.Background(), []string{"smf-0"})
	if n != 1 {
		t.Fatalf("first apply fired %d callbacks, want 1", n)
	}
	// Same set again — a watch re-snapshot with no real change must not
	// trigger a takeover reload on every event.
	s.apply(context.Background(), []string{"smf-0"})
	if n != 1 {
		t.Fatalf("unchanged set fired %d callbacks, want 1", n)
	}
	s.apply(context.Background(), []string{"smf-0", "smf-1"})
	if n != 2 {
		t.Fatalf("changed set fired %d callbacks, want 2", n)
	}
}

func TestApplySortsSoWatchOrderDoesNotMatter(t *testing.T) {
	a, b := newForTest("smf-1", shards), newForTest("smf-1", shards)
	a.apply(context.Background(), []string{"smf-0", "smf-1", "smf-2"})
	b.apply(context.Background(), []string{"smf-2", "smf-1", "smf-0"})
	for i := 0; i < shards; i++ {
		if a.Owns(i) != b.Owns(i) {
			t.Fatalf("shard %d ownership depends on event arrival order", i)
		}
	}
}

func TestMembersFromUsesLastPathElement(t *testing.T) {
	got := membersFrom([]*mvccpb.KeyValue{
		{Key: []byte("/mmt/membership/smf/smf-0")},
		{Key: []byte("/mmt/membership/smf/smf-1")},
	})
	if len(got) != 2 || got[0] != "smf-0" || got[1] != "smf-1" {
		t.Fatalf("membersFrom = %v", got)
	}
}

func TestCheckFailsWhenNotRegistered(t *testing.T) {
	s := newForTest("smf-0", shards)
	if err := s.Check(context.Background()); err == nil {
		t.Fatal("Check passed with an empty set")
	}
	s.apply(context.Background(), []string{"smf-1"})
	if err := s.Check(context.Background()); err == nil {
		t.Fatal("Check passed while absent from a non-empty set")
	}
	s.apply(context.Background(), []string{"smf-0", "smf-1"})
	if err := s.Check(context.Background()); err != nil {
		t.Fatalf("Check failed while registered: %v", err)
	}
}

// The epoch is what the timer wheel uses to tell "nothing has been
// reassigned since I armed this" from "the map moved". It must move on
// a real change and stay put otherwise.
func TestEpochAdvancesOnlyOnRealChanges(t *testing.T) {
	s := newForTest("smf-0", shards)
	start := s.Epoch()

	s.apply(context.Background(), []string{"smf-0"})
	afterFirst := s.Epoch()
	if afterFirst <= start {
		t.Fatalf("epoch %d did not advance on the first membership view", afterFirst)
	}

	// A watch reconnect re-reads the same members. Bumping here would
	// look like a reassignment and strand every timer armed off-owner.
	s.apply(context.Background(), []string{"smf-0"})
	if got := s.Epoch(); got != afterFirst {
		t.Fatalf("epoch moved %d -> %d on an unchanged set", afterFirst, got)
	}

	s.apply(context.Background(), []string{"smf-0", "smf-1"})
	if got := s.Epoch(); got <= afterFirst {
		t.Fatalf("epoch %d did not advance when a member joined", got)
	}
}

// Losing the lease IS a reassignment — peers have taken these shards —
// so it must advance the epoch as well as dropping ownership.
func TestEpochAdvancesOnSessionLoss(t *testing.T) {
	s := newForTest("smf-0", shards)
	s.apply(context.Background(), []string{"smf-0", "smf-1"})
	before := s.Epoch()

	done := make(chan struct{})
	close(done)
	s.watchSession(context.Background(), fakeSession{done})

	if got := s.Epoch(); got <= before {
		t.Fatalf("epoch %d did not advance on lease loss (was %d) — timers armed "+
			"off-owner would keep firing here", got, before)
	}
}

// The epoch must never go backwards: a reused value would let a stale
// timer match the current epoch and fire when it should not.
func TestEpochIsMonotonic(t *testing.T) {
	s := newForTest("smf-0", shards)
	prev := s.Epoch()
	sets := [][]string{
		{"smf-0"}, {"smf-0", "smf-1"}, {"smf-0"}, {"smf-0", "smf-1", "smf-2"}, {"smf-2"},
	}
	for _, m := range sets {
		s.apply(context.Background(), m)
		if got := s.Epoch(); got < prev {
			t.Fatalf("epoch went backwards %d -> %d on %v", prev, got, m)
		}
		prev = s.Epoch()
	}
}
