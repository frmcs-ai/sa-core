// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// saturation.go — the UDSF's saturation sources.
//
// # WHY THE UDSF NEEDS ITS OWN
//
// The UDSF is on the write path of EVERY registration: the AMF persists
// UE context through it, so registration throughput cannot exceed what
// this NF and its in-memory store will absorb. It nevertheless shipped
// with no saturation surface at all, which made it the one hot-path NF
// that could never appear in a binding label.
//
// That gap became visible at the target rate. The 10k-cp rung at 600
// registrations/s served 10,000/10,000 but with p95 = 1596 ms against a
// 1000 ms SLA — while every instrumented NF sat near idle (AMF 0.11,
// SMF 0.09, UPF 0.01) and the reported binding was "goroutines@0.04".
// Latency with nothing saturated means the queue is somewhere nobody
// measured. The UDSF was the obvious somewhere, and it was invisible.
//
// The candidate serialisers, each now a source:
//
//   - record-latency: the tail of one Nudsf record operation, which is
//     what the AMF actually waits on
//   - valkey-pool: the redis connection pool. A pool smaller than the
//     concurrent registration fan-in serialises every writer behind it,
//     and — exactly like the AMF→UDSF and SMF→SBI defects before it —
//     a client-library default is easy to ship without noticing
//   - record-inflight: operations in flight, the leading indicator that
//     moves before latency does
//   - goroutines: the process-wide backstop
package udsf

import (
	"context"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/store"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// udsfSaturation bundles the UDSF's sources.
type udsfSaturation struct {
	reg *saturation.Registry

	inFlight *saturation.ConcurrencySource
	latency  *saturation.LatencySource
}

// newUDSFSaturation builds the registry and installs the store bracket.
func newUDSFSaturation(v *store.Valkey) *udsfSaturation {
	s := &udsfSaturation{
		reg:      saturation.New("udsf"),
		inFlight: saturation.NewConcurrencySource("record-inflight", "operations", 0),
		latency: saturation.NewLatencySource(
			"record-latency",
			config.OperatorDuration("UDSF_RECORD_LATENCY_SLO"),
			config.OperatorFloat64("UDSF_LATENCY_QUANTILE"),
			config.OperatorInt("UDSF_LATENCY_SAMPLE_SIZE"),
		),
	}
	s.reg.Add(s.inFlight)
	s.reg.Add(s.latency)
	// Process-wide: goroutines, heap against GOMEMLIMIT, and the CPU
	// the collector takes to hold that heap. Memory is the one
	// resource whose exhaustion is not gradual — the container is
	// OOM-killed, and the restart reads as a fault rather than as a
	// capacity finding unless something watched the approach.
	saturation.AddProcessSources(s.reg, config.OperatorInt("UDSF_GOROUTINE_CEILING"))

	// The redis pool as a BOUNDED resource: in-use against PoolSize.
	// go-redis blocks a caller when the pool is exhausted, so 100%
	// utilisation with record-latency climbing IS the queue, read from
	// the other side — the same reasoning as the SMF's pgx pool source.
	// SHARD THROUGHPUT — the axis the memory sizing missed.
	//
	// The store was dimensioned by memory (~8.6 KB/call), but every
	// UE-associated AMF procedure opens with a UDSF READ (LoadUECtx),
	// and Service Request — the highest-rate procedure in the network —
	// is one of them. At 500M that is ~4M reads/s, roughly twice the
	// shard count the memory arithmetic gives, so reads bind FIRST and
	// nothing was measuring them: the other sources here cover the
	// client pool and this NF's own latency, not the server's
	// throughput against what a single-threaded command loop takes.
	//
	// Reports the BUSIEST shard for the same reason valkey-pool does:
	// a mean hides one hot shard behind N cold ones, and an uneven hash
	// is a real failure mode. See docs/ARCHITECTURE-AUDIT.md finding 1.
	s.reg.AddFunc("valkey-shard-ops", func() saturation.Sample {
		if v == nil {
			return saturation.Sample{Unit: "ops/s"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("UDSF_SHARD_OPS_TIMEOUT"))
		defer cancel()
		busiest, shards := v.ShardOpsPerSec(ctx)
		if shards == 0 {
			return saturation.Sample{Unit: "ops/s"}
		}
		return saturation.Sample{
			Used: busiest, Capacity: float64(config.OperatorInt("UDSF_SHARD_OPS_CEILING")), Unit: "ops/s",
		}
	})
	s.reg.AddFunc("valkey-pool", func() saturation.Sample {
		if v == nil {
			return saturation.Sample{Unit: "connections"}
		}
		// THE WORST SHARD, not the sum.
		//
		// Once the store is sharded (docs/STATE-TIER-SCALING.md) a
		// summed pool is actively misleading: with 8 shards, one
		// completely exhausted pool and seven idle ones reads as 12.5%
		// utilised while every caller hashing to that shard is blocked.
		// A saturation gauge exists to name the thing that runs out
		// first, so it reports the shard closest to running out. On a
		// single node this is the same number it always was.
		shards := v.PoolStatsByShard()
		if len(shards) == 0 {
			return saturation.Sample{Unit: "connections"}
		}
		size := v.PoolSizePerShard()
		var worstInUse int
		var timeouts uint32
		for _, st := range shards {
			inUse := int(st.TotalConns) - int(st.IdleConns)
			if inUse < 0 {
				inUse = 0
			}
			if inUse > worstInUse {
				worstInUse = inUse
			}
			// Timeouts is cumulative and per-node; SUM it. A caller
			// that waited out any shard's pool waited, and hiding that
			// behind a max would understate the queue.
			timeouts += st.Timeouts
		}
		return saturation.Sample{
			Used: float64(worstInUse), Capacity: float64(size), Unit: "connections",
			// Timeouts is cumulative: a non-zero value means callers
			// have ALREADY waited out the pool. Surfaced as queued so
			// it cannot be mistaken for healthy headroom.
			Queued: float64(timeouts),
		}
	})

	store.SetObserver(func() func() {
		start := time.Now()
		end := s.inFlight.Begin()
		return func() {
			end()
			s.latency.ObserveSince(start)
		}
	})
	return s
}
