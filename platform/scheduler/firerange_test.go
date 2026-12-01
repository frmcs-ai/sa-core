// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
)

// The due-only range replaced an unbounded prefix scan, and its
// correctness is entirely in the KEY ORDERING: etcd is asked for
// [byfire/, bound) and everything in that half-open range is fired
// without re-checking FireAt. If the bound sorted one position wrong,
// the scheduler would either fire timers early or never fire the ones
// landing exactly on a boundary — and every test that would catch it
// needs a live etcd, so the ordering is proved here instead.

func newRangeTestScheduler(t *testing.T) *Scheduler {
	t.Helper()
	return &Scheduler{cfg: Config{Prefix: "/mmt/test/timers/"}}
}

func TestByfireBound_IncludesExactlyDue(t *testing.T) {
	s := newRangeTestScheduler(t)
	now := time.Unix(0, 1_700_000_000_000_000_000)

	// A timer due at exactly `now` must be INSIDE [prefix, bound):
	// "due" is fireAt <= now, and a timer that lands on the boundary
	// instant is due.
	key := s.byfireKey(now, "ue-1", "T3560")
	bound := s.byfireBound(now)
	if !(key < bound) {
		t.Fatalf("a timer due exactly at now sorts outside the due range:\n key   = %s\n bound = %s", key, bound)
	}
}

func TestByfireBound_ExcludesTheNextNanosecond(t *testing.T) {
	s := newRangeTestScheduler(t)
	now := time.Unix(0, 1_700_000_000_000_000_000)

	// One nanosecond into the future must be OUTSIDE. Firing it would
	// be firing early, which for a supervision timer means aborting a
	// procedure that had not actually timed out.
	future := s.byfireKey(now.Add(time.Nanosecond), "ue-1", "T3560")
	bound := s.byfireBound(now)
	if future < bound {
		t.Fatalf("a timer 1ns in the future sorts inside the due range:\n key   = %s\n bound = %s", future, bound)
	}
}

// The separator matters: the padded nanosecond is followed by '/'
// (0x2F) in a real key and the bound appends '0' (0x30), so same-instant
// keys sort below the bound whatever the entity name is.
func TestByfireBound_HoldsForAnyEntityName(t *testing.T) {
	s := newRangeTestScheduler(t)
	now := time.Unix(0, 1_700_000_000_000_000_000)
	bound := s.byfireBound(now)

	for _, name := range []string{"", "0", "a", "zzzzzzzz", "ue-999999999", "~", "/slashed/"} {
		if k := s.byfireKey(now, name, "T"); !(k < bound) {
			t.Errorf("entity %q at the boundary sorts outside the range:\n key   = %s\n bound = %s",
				name, k, bound)
		}
	}
}

// Zero-padding is what makes lexicographic order equal numeric order.
// Without it "9..." would sort after "10..." and the scheduler would
// fire in the wrong sequence — and, worse, the due range would cut in
// the wrong place.
func TestByfireKeysSortInTimeOrder(t *testing.T) {
	s := newRangeTestScheduler(t)
	base := time.Unix(0, 1_700_000_000_000_000_000)
	prev := ""
	for _, d := range []time.Duration{
		0, time.Nanosecond, time.Microsecond, time.Millisecond,
		time.Second, time.Minute, time.Hour, 24 * time.Hour,
	} {
		k := s.byfireKey(base.Add(d), "ue-1", "T")
		if prev != "" && !(prev < k) {
			t.Fatalf("keys out of order at +%v:\n prev = %s\n next = %s", d, prev, k)
		}
		prev = k
	}
}

// A bound taken later must never exclude something an earlier bound
// included — the property that makes "come straight back for the next
// page" safe.
func TestByfireBoundIsMonotonic(t *testing.T) {
	s := newRangeTestScheduler(t)
	base := time.Unix(0, 1_700_000_000_000_000_000)
	prev := s.byfireBound(base)
	for _, d := range []time.Duration{time.Nanosecond, time.Millisecond, time.Second, time.Hour} {
		b := s.byfireBound(base.Add(d))
		if !(prev < b) {
			t.Fatalf("bound not monotonic at +%v:\n prev = %s\n next = %s", d, prev, b)
		}
		prev = b
	}
}

func TestMaxFirePerPassHasADefault(t *testing.T) {
	c := Config{
		Prefix: "/x/",
		Leader: &leader.Client{},
		OnFire: func(context.Context, string, fsm.Event) {},
	}
	// Validate fills defaults; the scan limit must never end up 0,
	// which clientv3 reads as "no limit" — exactly the unbounded scan
	// this bound exists to remove.
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if c.MaxFirePerPass <= 0 {
		t.Fatalf("MaxFirePerPass = %d after Validate — 0 means UNLIMITED to etcd", c.MaxFirePerPass)
	}
}
