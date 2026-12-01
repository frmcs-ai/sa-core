// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/redis/go-redis/v9"
)

// Observer brackets one Valkey operation for saturation accounting: it
// returns the function to call when the operation completes.
//
// WHY THIS EXISTS. The UDSF is on the write path of EVERY registration
// — the AMF persists UE context through it — and it had no saturation
// surface at all. At 600 registrations/s the 10k-cp rung measured
// registration p95 at 1596 ms against a 1000 ms SLA while every
// INSTRUMENTED NF sat near idle (AMF 0.11, SMF 0.09, UPF 0.01) and the
// binding label read "goroutines@0.04". Latency with nothing saturated
// means the queue is somewhere unmeasured, and the UDSF's in-memory
// store is the obvious candidate that nobody could see.
//
// Package-level, like the SMF's IPAM observer: the question "is the
// record store the binding resource" is asked of the UDSF, not of one
// connection.
var observer atomic.Pointer[func() func()]

// SetObserver installs the bracket. Pass nil to remove it.
func SetObserver(f func() func()) {
	if f == nil {
		observer.Store(nil)
		return
	}
	observer.Store(&f)
}

// observe brackets one operation; the returned func must be called on
// completion. Nil observer costs one atomic load.
func observe() func() {
	if obs := observer.Load(); obs != nil {
		return (*obs)()
	}
	return func() {}
}

// PoolStats exposes the redis client's connection-pool counters so the
// UDSF can publish them as a bounded resource. Returns nil before Start.
func (v *Valkey) PoolStats() *redis.PoolStats {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.cli == nil {
		return nil
	}
	return v.cli.PoolStats()
}

// PoolSize reports the per-node maximum connections, which is what
// PoolStats' counters have to be read against.
//
// Under cluster mode prefer PoolSizePerShard + PoolStatsByShard: a
// summed pool hides an exhausted shard behind idle ones.
func (v *Valkey) PoolSize() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.cli == nil {
		return 0
	}
	return v.poolSize
}

// ShardOpsPerSec reports `instantaneous_ops_per_sec` for the BUSIEST
// shard, and the count of shards it sampled.
//
// WHY THIS EXISTS. The store was sized by memory, and the audit showed
// that is the wrong axis: every UE-associated AMF procedure opens with
// a UDSF read (LoadUECtx), and Service Request — the highest-rate
// procedure in the network — is one of them. At 500M that is ~4M
// reads/s, about twice the shard count the memory arithmetic gives. So
// READS bind before memory does, and nothing was measuring them: the
// existing sources cover client-side pool and latency, not the server's
// own throughput against what a single-threaded command loop will take.
//
// The BUSIEST shard, not the sum, for the same reason valkey-pool
// reports the worst shard: one hot shard behind N cold ones is exactly
// the shape a mean hides, and a hash that spreads unevenly is a real
// failure mode rather than a hypothetical one.
//
// See docs/ARCHITECTURE-AUDIT.md finding 1.
func (v *Valkey) ShardOpsPerSec(ctx context.Context) (busiest float64, shards int) {
	v.mu.RLock()
	cli, clustered := v.cli, v.clustered
	v.mu.RUnlock()
	if cli == nil {
		return 0, 0
	}
	read := func(c *redis.Client) {
		if n, ok := opsFromInfo(c.Info(ctx, "stats").Val()); ok {
			shards++
			if n > busiest {
				busiest = n
			}
		}
	}
	if clustered {
		cc, ok := cli.(*redis.ClusterClient)
		if !ok {
			return 0, 0
		}
		var mu sync.Mutex
		_ = cc.ForEachMaster(ctx, func(ctx context.Context, node *redis.Client) error {
			val := node.Info(ctx, "stats").Val()
			mu.Lock()
			defer mu.Unlock()
			if n, ok := opsFromInfo(val); ok {
				shards++
				if n > busiest {
					busiest = n
				}
			}
			return nil
		})
		return busiest, shards
	}
	if c, ok := cli.(*redis.Client); ok {
		read(c)
	}
	return busiest, shards
}

// opsFromInfo pulls instantaneous_ops_per_sec out of an INFO reply.
func opsFromInfo(info string) (float64, bool) {
	const key = "instantaneous_ops_per_sec:"
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, key) {
			continue
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(line[len(key):]), 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
