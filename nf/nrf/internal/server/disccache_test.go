// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
)

func profiles(n int) []*gen.NFProfile {
	out := make([]*gen.NFProfile, n)
	for i := range out {
		out[i] = &gen.NFProfile{}
	}
	return out
}

func TestSecondCallHitsTheCache(t *testing.T) {
	c := newDiscCache(time.Minute)
	var calls int32
	load := func(context.Context) ([]*gen.NFProfile, error) {
		atomic.AddInt32(&calls, 1)
		return profiles(3), nil
	}
	for i := 0; i < 5; i++ {
		got, err := c.get(context.Background(), "AUSF", 0, load)
		if err != nil || len(got) != 3 {
			t.Fatalf("get %d: %v len=%d", i, err, len(got))
		}
	}
	if calls != 1 {
		t.Fatalf("%d DB calls for 5 identical discoveries", calls)
	}
	h, m, _ := c.stats()
	if h != 4 || m != 1 {
		t.Fatalf("hits=%d misses=%d, want 4/1", h, m)
	}
}

// THE POINT OF THE CACHE. At 1,664 reg/s a cold key is hit by hundreds
// of concurrent requests; without collapsing them each becomes its own
// query competing for 10 DB connections -- the exact queue this
// removes. A TTL alone does not fix a stampede.
func TestConcurrentMissesCollapseToOneQuery(t *testing.T) {
	c := newDiscCache(time.Minute)
	var calls int32
	release := make(chan struct{})
	load := func(context.Context) ([]*gen.NFProfile, error) {
		atomic.AddInt32(&calls, 1)
		<-release // hold the "query" open so all callers pile up
		return profiles(2), nil
	}
	const n = 200
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := c.get(context.Background(), "UDM", 0, load)
			if err == nil && len(got) != 2 {
				err = errors.New("wrong result length")
			}
			errs <- err
		}()
	}
	// Let them all arrive, then let the single query finish.
	time.Sleep(150 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("caller failed: %v", err)
		}
	}
	if calls != 1 {
		t.Fatalf("%d concurrent misses produced %d DB queries, want 1", n, calls)
	}
}

// Correctness is invalidation, not expiry. A newly registered NF must be
// discoverable at once: if it is invisible even for a TTL, its consumers
// fail discovery and back off, which at scale reads as an outage.
func TestMutationInvalidatesImmediately(t *testing.T) {
	c := newDiscCache(time.Hour) // long TTL: only invalidation can save us
	n := 1
	load := func(context.Context) ([]*gen.NFProfile, error) { return profiles(n), nil }

	if got, _ := c.get(context.Background(), "SMF", 0, load); len(got) != 1 {
		t.Fatal("seed failed")
	}
	n = 2 // an NF registers
	c.invalidate()
	got, err := c.get(context.Background(), "SMF", 0, load)
	if err != nil || len(got) != 2 {
		t.Fatalf("after invalidate got len=%d err=%v — the new NF is invisible",
			len(got), err)
	}
}

// A query that started BEFORE a mutation must not install what is now a
// stale read. Otherwise a slow query racing a deregistration pins a
// dead NF in the cache for a whole TTL.
func TestInFlightQueryRacingMutationIsNotCached(t *testing.T) {
	c := newDiscCache(time.Hour)
	started := make(chan struct{})
	release := make(chan struct{})
	var calls int32
	slow := func(context.Context) ([]*gen.NFProfile, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(started)
			<-release
		}
		return profiles(1), nil
	}
	done := make(chan struct{})
	go func() { defer close(done); c.get(context.Background(), "PCF", 0, slow) }()

	<-started
	c.invalidate() // a deregistration lands mid-query
	close(release)
	<-done

	// The stale result must NOT be serving: the next get re-queries.
	c.get(context.Background(), "PCF", 0, slow)
	if calls != 2 {
		t.Fatalf("calls=%d — the racing result was cached despite the mutation", calls)
	}
}

// A transient DB error must not be cached, or one blip becomes a TTL of
// blanket discovery failure.
func TestErrorsAreNotCached(t *testing.T) {
	c := newDiscCache(time.Hour)
	var calls int32
	load := func(context.Context) ([]*gen.NFProfile, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return nil, errors.New("connection refused")
		}
		return profiles(4), nil
	}
	if _, err := c.get(context.Background(), "NSSF", 0, load); err == nil {
		t.Fatal("expected the first call to fail")
	}
	got, err := c.get(context.Background(), "NSSF", 0, load)
	if err != nil || len(got) != 4 {
		t.Fatalf("second call did not recover: len=%d err=%v", len(got), err)
	}
}

func TestExpiryReQueries(t *testing.T) {
	c := newDiscCache(40 * time.Millisecond)
	var calls int32
	load := func(context.Context) ([]*gen.NFProfile, error) {
		atomic.AddInt32(&calls, 1)
		return profiles(1), nil
	}
	c.get(context.Background(), "CHF", 0, load)
	c.get(context.Background(), "CHF", 0, load)
	if calls != 1 {
		t.Fatalf("calls=%d before expiry", calls)
	}
	time.Sleep(70 * time.Millisecond)
	c.get(context.Background(), "CHF", 0, load)
	if calls != 2 {
		t.Fatalf("calls=%d — expiry did not re-query", calls)
	}
}

// The key is (nfType, limit) because those are the DB query's arguments.
// Service-name and S-NSSAI filters run in Go on the result, so they must
// NOT multiply the key space.
func TestKeyIsTypeAndLimitOnly(t *testing.T) {
	c := newDiscCache(time.Minute)
	var calls int32
	load := func(context.Context) ([]*gen.NFProfile, error) {
		atomic.AddInt32(&calls, 1)
		return profiles(1), nil
	}
	c.get(context.Background(), "UDR", 0, load)
	c.get(context.Background(), "UDR", 0, load)
	if calls != 1 {
		t.Fatalf("same key re-queried: %d", calls)
	}
	c.get(context.Background(), "UDR", 5, load) // different limit -> different query
	if calls != 2 {
		t.Fatalf("limit is not part of the key: %d", calls)
	}
}

func TestNilCacheIsPassthrough(t *testing.T) {
	var c *discCache
	var calls int32
	got, err := c.get(context.Background(), "AMF", 0,
		func(context.Context) ([]*gen.NFProfile, error) {
			atomic.AddInt32(&calls, 1)
			return profiles(2), nil
		})
	if err != nil || len(got) != 2 || calls != 1 {
		t.Fatalf("nil cache did not pass through: len=%d calls=%d err=%v",
			len(got), calls, err)
	}
	c.invalidate() // must not panic
}

// END-TO-END WIRING. The cache lives on the discovery handlers and the
// mutations happen on the management handlers -- two trees over one
// store. This asserts the hook actually connects them, because a cache
// that nothing invalidates is worse than no cache: it serves a
// deregistered NF until the TTL.
func TestManagementHookReachesTheDiscoveryCache(t *testing.T) {
	d := NewDisc(nil, nil, 60, 5*time.Second)
	if d.Cache() == nil {
		t.Fatal("NewDisc did not install a cache")
	}
	var n = 1
	load := func(context.Context) ([]*gen.NFProfile, error) { return profiles(n), nil }
	if got, _ := d.Cache().get(context.Background(), "AUSF", 0, load); len(got) != 1 {
		t.Fatal("seed failed")
	}

	h := &Handlers{}
	h.SetProfileChangeHook(d.InvalidateDiscovery)
	n = 2
	h.profileChanged() // an NF registers on the management tree

	got, err := d.Cache().get(context.Background(), "AUSF", 0, load)
	if err != nil || len(got) != 2 {
		t.Fatalf("management mutation did not reach the discovery cache: len=%d", len(got))
	}
}

// A Handlers with no hook installed must not panic -- tests and any
// deployment without discovery construct it that way.
func TestProfileChangedWithoutHookIsSafe(t *testing.T) {
	(&Handlers{}).profileChanged()
}
