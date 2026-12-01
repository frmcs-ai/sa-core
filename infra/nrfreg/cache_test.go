// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nrfreg

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// testID is any fixed instance id; the cache never inspects it.
var testID = uuid.MustParse("11111111-1111-1111-1111-111111111111")

func TestCache_HitAvoidsTheLookup(t *testing.T) {
	c := NewDiscoveryCache(time.Minute, time.Minute)
	calls := 0
	fn := func(context.Context) ([]DiscoveredProfile, error) {
		calls++
		return []DiscoveredProfile{{NfInstanceId: testID}}, nil
	}
	for i := 0; i < 100; i++ {
		got, err := c.Get(context.Background(), "SMF|AMF", fn)
		if err != nil || len(got) != 1 {
			t.Fatalf("get %d: %v %v", i, got, err)
		}
	}
	if calls != 1 {
		t.Fatalf("100 lookups made %d NRF calls, want 1", calls)
	}
}

// The whole point: at 108,000 procedures/s the NRF must not see
// 108,000 discoveries/s for a fact that changes at deployment rate.
func TestCache_ExpiryRefetches(t *testing.T) {
	c := NewDiscoveryCache(time.Minute, time.Minute)
	now := time.Now()
	c.now = func() time.Time { return now }

	calls := 0
	fn := func(context.Context) ([]DiscoveredProfile, error) {
		calls++
		return []DiscoveredProfile{{NfInstanceId: testID}}, nil
	}
	_, _ = c.Get(context.Background(), "k", fn)
	now = now.Add(2 * time.Minute) // past the TTL
	_, _ = c.Get(context.Background(), "k", fn)
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (one before and one after expiry)", calls)
	}
}

// A MISS must be cached too, briefly. Otherwise an NF that is genuinely
// absent gets re-queried at full procedure rate — the failure mode that
// most needs relief would generate the most load.
func TestCache_NegativeResultIsCachedBriefly(t *testing.T) {
	c := NewDiscoveryCache(time.Minute, 5*time.Second)
	now := time.Now()
	c.now = func() time.Time { return now }

	calls := 0
	fn := func(context.Context) ([]DiscoveredProfile, error) {
		calls++
		return nil, errors.New("no such NF")
	}
	for i := 0; i < 50; i++ {
		if _, err := c.Get(context.Background(), "k", fn); err == nil {
			t.Fatal("expected the error to be cached and returned")
		}
	}
	if calls != 1 {
		t.Fatalf("50 lookups of an absent NF made %d calls, want 1", calls)
	}

	// ...but only briefly, so recovery is quick.
	now = now.Add(6 * time.Second)
	_, _ = c.Get(context.Background(), "k", fn)
	if calls != 2 {
		t.Fatalf("calls = %d after the negative TTL, want 2", calls)
	}
}

// An EMPTY (but not errored) result is also a miss — an NF type with no
// instances yet must not be remembered for the full positive TTL.
func TestCache_EmptyResultUsesTheNegativeTTL(t *testing.T) {
	c := NewDiscoveryCache(time.Hour, 5*time.Second)
	now := time.Now()
	c.now = func() time.Time { return now }

	calls := 0
	fn := func(context.Context) ([]DiscoveredProfile, error) {
		calls++
		return nil, nil
	}
	_, _ = c.Get(context.Background(), "k", fn)
	now = now.Add(6 * time.Second)
	_, _ = c.Get(context.Background(), "k", fn)
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 — an empty result must expire on the NEGATIVE ttl", calls)
	}
}

// Invalidate is the seam the request path uses when a discovered peer
// turns out to be unreachable, and the seam an NRF change-notification
// handler will use (TS 29.510 §6.1.6.2).
func TestCache_InvalidateForcesRediscovery(t *testing.T) {
	c := NewDiscoveryCache(time.Hour, time.Hour)
	calls := 0
	fn := func(context.Context) ([]DiscoveredProfile, error) {
		calls++
		return []DiscoveredProfile{{NfInstanceId: testID}}, nil
	}
	_, _ = c.Get(context.Background(), "k", fn)
	c.Invalidate("k")
	_, _ = c.Get(context.Background(), "k", fn)
	if calls != 2 {
		t.Fatalf("calls = %d after Invalidate, want 2", calls)
	}
}

func TestCache_InvalidateAllClearsEverything(t *testing.T) {
	c := NewDiscoveryCache(time.Hour, time.Hour)
	fn := func(context.Context) ([]DiscoveredProfile, error) {
		return []DiscoveredProfile{{NfInstanceId: testID}}, nil
	}
	_, _ = c.Get(context.Background(), "a|b", fn)
	_, _ = c.Get(context.Background(), "c|d", fn)
	if c.Len() != 2 {
		t.Fatalf("len = %d, want 2", c.Len())
	}
	c.InvalidateAll()
	if c.Len() != 0 {
		t.Fatalf("len = %d after InvalidateAll, want 0", c.Len())
	}
}

// Different (target, requester) pairs must not share an entry — they
// are different questions with different answers.
func TestCache_KeysAreNotShared(t *testing.T) {
	c := NewDiscoveryCache(time.Hour, time.Hour)
	calls := 0
	fn := func(context.Context) ([]DiscoveredProfile, error) {
		calls++
		return []DiscoveredProfile{{NfInstanceId: testID}}, nil
	}
	_, _ = c.Get(context.Background(), "SMF|AMF", fn)
	_, _ = c.Get(context.Background(), "PCF|AMF", fn)
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 — distinct keys must not share", calls)
	}
}

// A nil cache must degrade to the uncached call rather than panicking:
// it is the natural "feature off" value and gets passed by accident.
func TestCache_NilPassesThrough(t *testing.T) {
	var c *DiscoveryCache
	calls := 0
	got, err := c.Get(context.Background(), "k", func(context.Context) ([]DiscoveredProfile, error) {
		calls++
		return []DiscoveredProfile{{NfInstanceId: testID}}, nil
	})
	if err != nil || len(got) != 1 || calls != 1 {
		t.Fatalf("nil cache did not pass through: got=%v err=%v calls=%d", got, err, calls)
	}
	c.Invalidate("k") // must not panic
	c.InvalidateAll() // must not panic
	if c.Len() != 0 {
		t.Fatal("nil cache Len must be 0")
	}
}

// Concurrent callers must not corrupt the map. Duplicate lookups on a
// cold cache are accepted by design (see the note on Get); what is not
// acceptable is a data race or a wrong answer.
func TestCache_ConcurrentGetIsSafe(t *testing.T) {
	c := NewDiscoveryCache(time.Minute, time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := c.Get(context.Background(), "k", func(context.Context) ([]DiscoveredProfile, error) {
				return []DiscoveredProfile{{NfInstanceId: testID}}, nil
			})
			if err != nil || len(got) != 1 {
				t.Errorf("concurrent get: %v %v", got, err)
			}
		}()
	}
	wg.Wait()
}
