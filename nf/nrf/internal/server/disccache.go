// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"context"
	"strconv"
	"sync"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// discCache caches the DATABASE RESULT of NF discovery.
//
// # WHY
//
// Measured on the 1M rung, 2026-08-25. With ~1,664 registrations/s the
// NRF sat at 1342% of its 100 ms SBI-latency SLO while every other
// resource on it was idle:
//
//   - sbi-latency   1.342     0.100    1342.4%  saturated
//     sbi-inflight      0  unbounded            ok      <- nothing in flight
//     heap/goroutines/gc                        ok      <- 0.7% / 0.4% / 0.0%
//     nrf-postgres      0        10  QUEUED 10           <- the whole story
//
// Every discovery ran `store.List(nfType, limit)` against Postgres
// through a pool of 10 connections per replica. The NRF was not
// computing; it was queueing for a database connection. Discovery is
// the hottest read path in the estate — every registration performs
// several — and NF profiles change on registration, heartbeat and
// deregistration, which are seconds-to-minutes events. Reading the
// database thousands of times a second to answer a question whose
// answer changes once a minute is the whole defect.
//
// # WHAT IS CACHED, AND WHAT DELIBERATELY IS NOT
//
// The key is (nfType, limit) — exactly the arguments to the DB query.
// The service-name and S-NSSAI filters run in Go AFTER the query, on
// the candidate set, so they are applied per-request to the cached
// result rather than multiplying the key space. Caching the filtered
// RESPONSE instead would have produced a key per distinct filter
// combination, a far lower hit rate, and unbounded growth.
//
// # SINGLE-FLIGHT IS THE POINT, NOT THE TTL
//
// A TTL alone does not fix a stampede. At 1,664 reg/s a cold or expired
// entry is hit by hundreds of concurrent requests, and without
// collapsing them each becomes its own DB query competing for those 10
// connections — precisely the queue being removed. Concurrent misses
// for the same key therefore share ONE query and one result.
//
// # CORRECTNESS: INVALIDATE, DO NOT MERELY EXPIRE
//
// The TTL is a backstop, not the correctness mechanism. Every mutation
// (Put / Delete / Heartbeat-revive / PatchField) invalidates, so a
// newly registered NF is discoverable immediately rather than after the
// TTL. This matters at bring-up: an NF that registers and is then
// invisible for even a second causes its consumers to fail discovery
// and back off, which at scale looks like a dependency outage.
type discCache struct {
	ttl time.Duration

	mu      sync.Mutex
	entries map[string]*discEntry
	// gen is bumped on every mutation. An in-flight query that started
	// before a mutation must NOT populate the cache with what is now a
	// stale read — it carries the generation it began under and is
	// discarded if that no longer matches. Without this, a slow query
	// racing a deregistration can install a dead NF for a whole TTL.
	gen uint64

	hits, misses, flights uint64
}

type discEntry struct {
	ready   chan struct{} // closed when the result is populated
	profs   []*gen.NFProfile
	err     error
	expires time.Time
	gen     uint64
}

func newDiscCache(ttl time.Duration) *discCache {
	if ttl <= 0 {
		ttl = config.OperatorDuration("NRF_DISCOVERY_CACHE_TTL")
	}
	return &discCache{ttl: ttl, entries: map[string]*discEntry{}}
}

func discKey(nfType string, limit int) string {
	return nfType + "\x00" + strconv.Itoa(limit)
}

// get returns the cached candidate set for (nfType, limit), calling
// load exactly once per key per TTL even under concurrent demand.
//
// The returned slice is SHARED. Callers must treat it as read-only —
// the discovery handler already does, because its filters build new
// slices rather than mutating in place.
func (c *discCache) get(ctx context.Context, nfType string, limit int,
	load func(context.Context) ([]*gen.NFProfile, error)) ([]*gen.NFProfile, error) {

	if c == nil {
		return load(ctx)
	}
	key := discKey(nfType, limit)
	now := time.Now()

	c.mu.Lock()
	if e, ok := c.entries[key]; ok {
		select {
		case <-e.ready:
			if now.Before(e.expires) && e.err == nil {
				c.hits++
				c.mu.Unlock()
				return e.profs, nil
			}
			// Expired or previously failed: fall through and re-load.
			delete(c.entries, key)
		default:
			// A query for this key is already in flight. Wait for it
			// instead of issuing a second one -- this is the collapse
			// that removes the stampede.
			c.flights++
			c.mu.Unlock()
			select {
			case <-e.ready:
				return e.profs, e.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	c.misses++
	e := &discEntry{ready: make(chan struct{}), gen: c.gen}
	c.entries[key] = e
	c.mu.Unlock()

	e.profs, e.err = load(ctx)
	e.expires = time.Now().Add(c.ttl)
	close(e.ready)

	c.mu.Lock()
	// Discard if a mutation landed while this query was running, or if
	// it failed -- a failed load must not be cached for a whole TTL,
	// which would turn one transient DB error into seconds of blanket
	// discovery failure.
	if e.gen != c.gen || e.err != nil {
		if cur, ok := c.entries[key]; ok && cur == e {
			delete(c.entries, key)
		}
	}
	c.mu.Unlock()
	return e.profs, e.err
}

// invalidate drops every cached entry. Called on any profile mutation.
//
// Whole-cache rather than per-key on purpose: the key is (nfType,
// limit) and a mutation names an INSTANCE, whose type is known but
// whose presence may affect entries at several limits. The cache holds
// a handful of keys — one per NF type in play — so clearing it is
// cheap, and being obviously correct beats being narrowly clever on a
// path where staleness means an NF is undiscoverable.
func (c *discCache) invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.gen++
	c.entries = map[string]*discEntry{}
	c.mu.Unlock()
}

// stats reports hit/miss/collapsed-flight counts for the metrics
// surface. A hit rate that is not overwhelmingly high at scale means
// the TTL is too short or invalidation is firing too often, and both
// are worth knowing before the DB pool starts queueing again.
func (c *discCache) stats() (hits, misses, flights uint64) {
	if c == nil {
		return 0, 0, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, c.flights
}
