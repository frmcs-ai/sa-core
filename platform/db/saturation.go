// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package db

import (
	"sync/atomic"

	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// SaturationSource exposes the pgx pool as a saturation.Source.
//
// # WHY THIS EXISTS
//
// The SBI connection pool got a saturation source only after it caused
// an outage that took a day to bisect: CPU was idle, the process looked
// healthy, and registrations failed because a pool nobody was watching
// had bound. The Postgres pool is the same shape of resource with the
// same absence of a gauge, and it already has a recorded incident of
// its own — the CNPG manifest carries a comment about the cluster
// sitting at "too many clients" because 9 NF replicas' pools summed
// past max_connections.
//
// So this reports the same two things PoolSource does, and the second
// is again the important one:
//
//   - Used/Capacity: acquired connections against MaxConns. Only pins
//     once the pool is already the bottleneck.
//   - Queued: pgxpool's EmptyAcquireCount RATE — acquisitions that
//     found no free connection and had to wait for one. This rises
//     while utilisation still looks fine, which is what makes it the
//     leading indicator.
//
// Note what this does NOT see: behind a transaction-mode pooler the
// pgx pool is a pool of connections to PGBOUNCER, not to Postgres. It
// will look healthy while PgBouncer's own server-side pool queues,
// because that queue is one hop further away. The pooler's own
// SHOW POOLS (cl_waiting, sv_active) is the matching signal there, and
// nothing in this process can substitute for it.
type SaturationSource struct {
	name string
	pool *Pool

	// lastEmpty carries the previous EmptyAcquireCount so Sample can
	// report a delta rather than a monotonic total. A cumulative
	// counter in a Queued field would read as permanent saturation
	// forever after one brief stall.
	//
	// Atomic because Sample is called from the Prometheus scrape AND
	// the operator endpoint, which are different goroutines. Two
	// concurrent samplers split one interval's delta between them;
	// that is a far smaller error than the race a plain field would
	// have, and it needs no lock on an observability path.
	lastEmpty atomic.Uint64
}

// NewSaturationSource builds the source. name is conventionally
// "<nf>-postgres". The Pool may be unstarted — Sample reports an
// unbounded, empty sample until Start has run, which is the honest
// reading rather than a fabricated zero-of-zero.
func NewSaturationSource(name string, p *Pool) *SaturationSource {
	return &SaturationSource{name: name, pool: p}
}

// Name implements saturation.Source.
func (s *SaturationSource) Name() string { return s.name }

// Sample implements saturation.Source.
//
// saturation.Source documents that Sample must be cheap and
// non-blocking. pgxpool.Stat takes the pool's own lock briefly and
// copies counters; it does not wait on a connection, so it is safe on
// the scrape path.
func (s *SaturationSource) Sample() saturation.Sample {
	if s == nil || s.pool == nil {
		return saturation.Sample{Unit: "conns"}
	}
	pool := s.pool.Pool()
	if pool == nil {
		// Not started, or already stopped. Capacity 0 means "no known
		// ceiling", so this contributes nothing to the NF score rather
		// than contributing a misleading zero.
		return saturation.Sample{Unit: "conns"}
	}
	st := pool.Stat()

	empty := uint64(st.EmptyAcquireCount())
	prev := s.lastEmpty.Swap(empty)
	var waited float64
	if empty > prev {
		waited = float64(empty - prev)
	}

	return saturation.Sample{
		Used:     float64(st.AcquiredConns()),
		Capacity: float64(st.MaxConns()),
		Queued:   waited,
		Unit:     "conns",
	}
}
