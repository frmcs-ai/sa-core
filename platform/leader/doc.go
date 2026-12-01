// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package leader provides etcd-backed mutual exclusion for the
// coordinate-among-replicas pattern.
//
// Use case: a single NF deployment has N replicas, and exactly ONE of
// them at a time should run a given periodic task (PFCP heartbeat
// owner, scheduled GC of stale state, NRF self-heartbeat write, ...).
// Each replica calls Lock; only the holder runs the task; if the
// holder dies, etcd's lease TTL expires and a peer can take over.
//
// This package intentionally provides only the mutex flavour of
// coordination. The richer "leader election" pattern (one replica is
// elected, gets notified on stepdown, others wait in a queue) lives
// in etcd's concurrency.Election and can be added here when a Phase-5+
// NF actually needs it.
//
// Per the engine commitments: etcd is the discovery / leader-election
// substrate. Valkey is NOT used for this — it doesn't have the
// linearizability guarantees that leader election requires.
package leader
