// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package membership answers one question for a set of NF replicas:
// which instance owns which shard.
//
// # WHY IT IS SEPARATE FROM THE THING IT SERVES
//
// platform/timerwheel deliberately does not know how ownership is
// decided — it declares an Owner interface and asks. This package is
// the other half of that seam. Keeping them apart is what keeps the
// consensus dependency off the timer path: the wheel arms and fires
// with no I/O and no etcd client, while this package talks to etcd at
// MEMBERSHIP rate — a handful of events per day — which is exactly the
// workload etcd is good at.
//
// The same seam serves anything else that needs "exactly one instance
// does this per key": the Set is not timer-specific.
//
// # HOW OWNERSHIP IS DECIDED
//
// Rendezvous hashing (highest random weight). For each shard, every
// member computes hash(memberID, shard) and the highest score wins.
// Every member computes the same answer from the same member list, with
// no coordination round and no assignment stored anywhere.
//
// The property that matters is MINIMAL DISRUPTION. Modulo assignment
// (shard % len(members)) reshuffles nearly every shard when one member
// joins or leaves — at 500M that is a whole-estate timer reload for a
// single pod restart. Rendezvous moves only the shards the departing
// member held: one pod leaving a set of N moves 1/N of the shards, and
// the other N-1 members keep everything they had.
//
// # THE FAILURE DIRECTION IS DELIBERATE
//
// Two instances firing one timer is worse than none firing it. A
// duplicate NAS supervision expiry is a spurious release of a live
// session; a late one is a session released late, which the durable
// record and Recover already handle.
//
// So this package FAILS CLOSED. Ownership is anchored to the etcd
// lease that registers this member. If the lease is lost — process
// partitioned from etcd, session expired — Owns returns false for every
// shard, immediately, because the instance can no longer prove it is a
// member and its peers have by then been told it is gone. It comes back
// only when the registration is re-established.
//
// That is the split-brain case that actually happens: the pod is alive
// and healthy, etcd is unreachable from it, its lease expires, a peer
// takes its shards. Without the lease check both would fire.
//
// # TAKEOVER
//
// A membership change means this instance may have GAINED shards, and
// the timers in them were armed by somebody else and exist only in the
// durable store. OnChange fires after every recomputation so the owner
// of the seam can reload them — for the timer wheel that is Recover,
// which is idempotent, so reloading on every change (rather than only
// on gains) is both simpler and safe.
package membership
