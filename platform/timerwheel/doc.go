// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package timerwheel is a sharded, durable timer substrate for the
// network-side supervision timers — a drop-in replacement for the
// etcd-backed platform/scheduler on the same fsm.Scheduler contract.
//
// # WHY NOT ETCD
//
// The etcd scheduler works and is correct. What it cannot do is rate.
//
// Every armed timer is an etcd write, and etcd is Raft-replicated with
// an fsync per write: its ceiling is a consensus round trip plus a disk
// barrier, measured in thousands of writes per second, and no instance
// size moves it because neither of those costs is CPU.
//
// The timers in question are per-procedure. At 500M subscribers the
// 3GPP periodic-registration timer alone (T3512, 54 min default)
// against ~350M registered UEs is ~108,000 arm/disarm pairs per second,
// before mobility and before any recovery storm. That is two orders of
// magnitude past what a consensus store will take.
//
// Worse, it is the SAME etcd the AMF Set leases its pointers from. Load
// from timers would starve pointer leasing, turning a signalling-rate
// problem into an AMF IDENTITY outage — a much larger failure than the
// one that caused it.
//
// # WHAT TIMERS ACTUALLY NEED
//
// They were put in etcd because it was the available durable store, not
// because they need what etcd provides. Separating the requirements:
//
//	durability     yes — a timer must survive the pod that armed it
//	partitioning   yes — 100K+/s only works if it divides
//	ordering       per entity only; two UEs' timers never interact
//	consensus      NO — nobody has to agree on WHEN a timer fires,
//	               only that exactly one instance fires it
//
// Consensus is the expensive one and the one not required. So:
//
//   - the deadline lives in the UDSF, which is already sharded by SUPI
//     and already on every UE's path, so durability costs one write to
//     a sharded store rather than a consensus round trip.
//
//     CAVEAT, measured later and now HANDLED: "a store that is being
//     written anyway" is
//     true for per-procedure timers and FALSE for the AMF's
//     MOBILE-REACHABLE, which is an extra write per idle transition and
//     therefore per Service Request. At 500M that is the largest single
//     write load in the core. See docs/TIMER-INFRASTRUCTURE-AUDIT.md §5
//     — the answer is the DERIVED-TIMER class below, since the
//     deadline is already implied by the UE context;
//
//   - the wheel itself is in-process and sharded by entity key, so
//     arming is a heap push under a per-shard mutex — no I/O at all on
//     the hot path when durability is off, and one sharded KV write
//     when it is on;
//
//   - "exactly one instance fires it" becomes an OWNERSHIP question
//     (which instance owns which shard), not an agreement question, and
//     ownership changes at membership rate — a handful of events per
//     day — which is exactly what etcd is good at.
//
// That is the split this package exists to make: etcd keeps
// coordination (leader election, AMF pointer leases, shard ownership);
// timers move to a substrate sized for their rate.
//
// # DERIVED TIMERS
//
// Some timers do not need a durable record at all, because their
// deadline is a pure FUNCTION of state the NF already persists.
//
// The AMF's reachability supervision is the case that forced this.
// MOBILE-REACHABLE is armed for every registered UE on NAS release and
// runs for the best part of an hour, so its arm/cancel rate follows
// Service Request — millions per second at 500M — and every one of
// those writes re-records a deadline the UE context already implies
// (CMIdleSince + MobileReachable). Storing it twice costs the state
// tier roughly as much as everything else put together.
//
// Config.IsDerived marks such IDs. The wheel arms them in memory and
// never writes, never deletes on cancel, never deletes on fire.
// Config.Rederive rebuilds them at recovery from the NF's own records,
// and is called from Recover so Start and every membership takeover use
// the same path the durable timers do.
//
// The trade is explicit: recovery reads the NF's records instead of the
// wheel's — the same shape of scan, replacing rather than adding to it
// — and reachability recovery becomes only as good as the UE context,
// which is the record whose loss would make the timer meaningless
// anyway. See docs/TIMER-INFRASTRUCTURE-AUDIT.md §5.
//
// # SHARDING
//
// A timer's shard is hash(entityKey) mod ShardCount. The entity key is
// the UE or session reference, so ALL of one UE's timers land in one
// shard and are served by one goroutine holding one lock. Two UEs never
// contend, and the arming cost does not grow with the number of UEs.
//
// Each shard is an independent min-heap plus a goroutine that sleeps
// until the earliest deadline. A shard with no timers costs a blocked
// goroutine and nothing else.
//
// # OWNERSHIP, AND WHY IT IS A SEAM
//
// Exactly one instance must fire a given timer. Owner is the seam that
// decides which:
//
//   - the default (OwnAll) suits a single instance, or a deployment
//     where each NF replica arms only timers for entities it is already
//     serving — the common case, since an AMF arms T3512 for UEs it is
//     the serving AMF of;
//   - a membership-backed Owner assigns shards across replicas and
//     reassigns on membership change, at which point the new owner
//     calls Recover to reload the deadlines it inherited from the UDSF.
//
// Making ownership an interface rather than a built-in keeps the
// consensus dependency OUT of the timer path: the wheel never talks to
// etcd, it only asks a question that a membership layer answers.
package timerwheel
