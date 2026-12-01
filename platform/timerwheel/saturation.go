// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import "time"

// Stats is the wheel's own view of itself, for the NF's saturation
// registry.
//
// # WHY THIS DID NOT EXIST AND SHOULD HAVE
//
// The 10k-cp rung's method is that every bounded resource carries a
// gauge, so the binding label names the constraint instead of somebody
// guessing. The timer substrate had no gauge at all — not pending
// count, not queue depth, not lateness — which means the one component
// whose whole job is to be ON TIME had no measurement of whether it
// was. A wheel that is 30 seconds behind and a wheel that is idle look
// identical from outside.
type Stats struct {
	// Pending is the total armed timer count across shards.
	Pending int

	// MaxShardPending is the deepest single shard. Reported separately
	// because a mean hides the case that actually hurts: one entity key
	// family hashing into one shard, so one goroutine carries the load
	// while 63 sit idle and the average looks fine.
	MaxShardPending int

	// MaxLate is the worst recent dispatch lateness across shards — how
	// far past its deadline a timer was when its handler STARTED. This
	// is the number that says whether the substrate is doing its job.
	MaxLate time.Duration

	// QueueDepth / QueueCapacity are the clock→dispatch handoff, worst
	// shard. Depth approaching capacity means expiry HANDLING is behind,
	// which is a different fault from the wheel being behind and wants a
	// different fix.
	QueueDepth    int
	QueueCapacity int

	// Blocked counts how many times a clock goroutine had to wait for a
	// full dispatch queue. Non-zero means some timer fired late because
	// of the handler, not the clock — the earliest honest warning the
	// wheel can give.
	Blocked int64

	// NotOwned counts expiries dropped because this instance does not
	// own the shard. It should be ZERO: a rising count means timers are
	// being armed away from their owner, so they wait for that owner's
	// next recovery instead of firing on time.
	NotOwned int64
}

// Stats samples the wheel. Cheap: one lock per shard, no iteration over
// timers, so it is safe to call on every /saturation scrape.
func (w *Wheel) Stats() Stats {
	st := Stats{QueueCapacity: w.cfg.DispatchQueue}
	for _, s := range w.shards {
		n := s.len()
		st.Pending += n
		if n > st.MaxShardPending {
			st.MaxShardPending = n
		}
		if late := time.Duration(s.lateNs.Load()); late > st.MaxLate {
			st.MaxLate = late
		}
		if d := len(s.fireCh); d > st.QueueDepth {
			st.QueueDepth = d
		}
		st.Blocked += s.blocked.Load()
	}
	st.NotOwned = w.notOwned.Load()
	return st
}
