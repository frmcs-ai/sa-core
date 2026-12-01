// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nrfreg

import (
	"context"
	"sync"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// DiscoveryCache memoises NF discovery results.
//
// # WHY
//
// The NRF was the busiest NF in the core at the 600 calls/s rung —
// binding label `nrf:sbi-latency@0.46`, ten times the next NF, on a
// deployment with eleven NFs and about thirty pods. Discovery load
// scales with (NF instances x procedure rate), and both grow with
// subscribers, so it gets worse in two dimensions at once.
//
// The deeper problem is not the NRF's speed. It is that asking before
// every procedure treats a SLOWLY-CHANGING FACT as a hot lookup. NF
// topology changes when an operator scales or upgrades something —
// minutes to days apart — while procedures run at ~108,000/s at 500M
// subscribers. Caching does not paper over a slow NRF; it stops
// misusing a registry as a request-path dependency.
//
// # WHY IT IS A NEGATIVE CACHE TOO
//
// A miss is cached, briefly. Without that, an NF type that is
// genuinely absent — mid-deployment, or simply not deployed in this
// profile — is re-queried at full procedure rate, so the failure mode
// that most needs relief (a peer being down) generates the MOST
// discovery load. The negative TTL is short so recovery is quick, but
// it must not be zero.
//
// # STALENESS IS BOUNDED AND DELIBERATE
//
// A cached entry can name an NF instance that has since gone away. The
// caller finds out the ordinary way — the request fails — and
// Invalidate drops the entry so the next call re-discovers. That is
// strictly better than the uncached behaviour, where the SAME stale
// answer arrives from the NRF anyway if its heartbeat has not yet
// aged the profile out.
//
// TS 29.510 §6.1.6.2 defines NRF change subscriptions, which would let
// the NRF push invalidations instead of the TTL guessing. That is the
// right end state and is a strictly additive change: Invalidate is
// already the seam a notification handler would call.
type DiscoveryCache struct {
	mu      sync.RWMutex
	entries map[string]*cacheEntry

	ttl    time.Duration
	negTTL time.Duration
	now    func() time.Time // injectable for tests
}

type cacheEntry struct {
	profiles []DiscoveredProfile
	err      error
	expires  time.Time
}

// DefaultDiscoveryTTL is how long a successful discovery is reused.
// 30s is well under the NRF's own heartbeat-driven ageing, so the cache
// cannot hold a profile the NRF has already retired for long, while
// still collapsing ~30 seconds' worth of procedure-rate lookups into
// one request.
var DefaultDiscoveryTTL = config.OperatorDuration("NRF_DISCOVERY_CACHE_TTL")

// DefaultNegativeTTL is how long "no such NF" is remembered. Short, so
// an NF appearing is picked up quickly; non-zero, so an absent NF does
// not generate discovery load at procedure rate.
var DefaultNegativeTTL = config.OperatorDuration("NRF_DISCOVERY_NEGATIVE_TTL")

// NewDiscoveryCache builds a cache. Zero TTLs take the defaults.
func NewDiscoveryCache(ttl, negTTL time.Duration) *DiscoveryCache {
	if ttl <= 0 {
		ttl = DefaultDiscoveryTTL
	}
	if negTTL <= 0 {
		negTTL = DefaultNegativeTTL
	}
	return &DiscoveryCache{
		entries: map[string]*cacheEntry{},
		ttl:     ttl,
		negTTL:  negTTL,
		now:     time.Now,
	}
}

// DiscoverFunc is the uncached lookup the cache wraps.
type DiscoverFunc func(ctx context.Context) ([]DiscoveredProfile, error)

// Get returns the cached profiles for key, calling fn on a miss.
//
// NOTE ON CONCURRENCY: this does not single-flight. Under a cold cache
// and high concurrency, several callers may each issue one discovery
// before the first result lands — bounded by the number of concurrent
// callers, once, and then the cache serves everyone. Single-flighting
// would add a per-key lock held across a network call, which is the
// shape that turns a slow NRF into a stalled NF. The bounded duplicate
// is the cheaper trade.
func (c *DiscoveryCache) Get(ctx context.Context, key string, fn DiscoverFunc) ([]DiscoveredProfile, error) {
	if c == nil {
		return fn(ctx)
	}
	now := c.now()

	c.mu.RLock()
	e, ok := c.entries[key]
	c.mu.RUnlock()
	if ok && now.Before(e.expires) {
		return e.profiles, e.err
	}

	profiles, err := fn(ctx)

	ttl := c.ttl
	if err != nil || len(profiles) == 0 {
		ttl = c.negTTL
	}
	c.mu.Lock()
	c.entries[key] = &cacheEntry{profiles: profiles, err: err, expires: now.Add(ttl)}
	c.mu.Unlock()
	return profiles, err
}

// Invalidate drops an entry. Call it when a discovered peer turns out
// to be unreachable — the request path is the fastest detector of a
// stale profile there is — and from an NRF change-notification handler
// once TS 29.510 §6.1.6.2 subscriptions are wired.
func (c *DiscoveryCache) Invalidate(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

// InvalidateAll drops every entry — for an NRF reconnect, where the
// whole view may have moved.
func (c *DiscoveryCache) InvalidateAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.entries = map[string]*cacheEntry{}
	c.mu.Unlock()
}

// Len reports cached keys. Diagnostics and tests.
func (c *DiscoveryCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// DiscoverAllCached is DiscoverAll behind the cache. Key is the
// (target, requester) pair, which is exactly what varies the answer.
func (c *Client) DiscoverAllCached(ctx context.Context, cache *DiscoveryCache,
	targetNFType, requesterNFType string) ([]DiscoveredProfile, error) {
	key := targetNFType + "|" + requesterNFType
	return cache.Get(ctx, key, func(ctx context.Context) ([]DiscoveredProfile, error) {
		return c.DiscoverAll(ctx, targetNFType, requesterNFType)
	})
}
