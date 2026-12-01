// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package scheduler is a leader-elected persistent timer wheel built
// on etcd's ordered key-value store. It implements fsm.Scheduler so
// that a PersistentDispatcher's Action.Timers survive pod death:
// when the leader replica dies its lease expires, a peer wins the
// election, and the new leader resumes firing from the same persisted
// timer set without losing any entries.
//
// # Why etcd, not UDSF
//
// The persistent state path for NF context is UDSF (TS 29.598) per
// the project's "one state path" rule. Timers are NOT subscriber
// context — they are *coordination state* whose only consumer is the
// timer-firing leader. Using etcd for them is justified by two
// concrete facts:
//
//  1. The curated Nudsf YAML (Phase-1 subset) does not expose
//     RecordCollection search (TS 29.598 §6.1.3.2 / §5.2.2.6).
//     Without it there is no way to enumerate "all records whose
//     fireAt <= now" — and that ordered range scan is the timer
//     wheel's central operation. etcd's prefix-Range gives it
//     trivially.
//  2. A timer's payload (OnFire event + entityKey + timerID) is
//     small — bytes, not KB — and is meaningless outside the
//     timer-leader loop. Putting it in etcd does not create a second
//     source of truth for any UE/session state; the UE context still
//     lives entirely in UDSF.
//
// When RecordCollection lands in a later Nudsf curation phase this
// package can be reimplemented behind the same fsm.Scheduler
// interface without disturbing its callers.
//
// # Key layout (under cfg.Prefix)
//
//	{Prefix}/byfire/{fireNs}/{entityKey}/{timerID}  -> JSON envelope
//	{Prefix}/byid/{entityKey}/{timerID}             -> "byfire" key (reverse index)
//	{Prefix}/leader                                 -> leader-election mutex
//
// fireNs is the timer's fire time encoded as a 20-digit zero-padded
// unix-nanosecond string, so lexicographic byte order equals
// chronological order — making a prefix-scan ordered by fireAt
// trivial and revision-free.
//
// # Fire loop semantics
//
//   - Only the elected leader fires. Non-leader replicas may still
//     call Arm / Cancel — their writes land in etcd and the leader
//     picks them up on the next tick.
//   - Fire-then-delete is replaced by delete-then-fire under an etcd
//     transaction comparing ModRevision; this prevents a stepped-down
//     leader and the new leader from firing the same timer twice.
//   - Cancel is best-effort: a Cancel that races with a fire may
//     either succeed (timer never fires) or no-op (timer already
//     deleted by the firing path). The Handler must therefore tolerate
//     a timer event arriving for a timer it just cancelled — same
//     idempotency requirement as for stale UE retransmits.
//   - On clean Stop the fire loop exits without releasing the leader
//     lock; the lock auto-releases when the etcd session lease
//     expires (typically a few seconds), so a peer can take over
//     promptly.
//
// # OnFire callback contract
//
// The OnFire callback runs the dispatcher event for the timer. It
// MUST be safe to invoke concurrently for different entityKeys
// (the loop fires due timers serially, but the callback may schedule
// async work). The PersistentDispatcher's per-entity keyed lock
// supplies the ordering guarantee on the receiving side.
package scheduler
