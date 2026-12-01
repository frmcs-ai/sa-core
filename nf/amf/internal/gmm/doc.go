// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package gmm implements the AMF's 5GMM (5G Mobility Management) state
// machine per TS 24.501 §5 — the per-UE protocol that drives
// registration, authentication, security context, and deregistration.
//
// # Slice 2a scope (this commit)
//
// Only the entry point: an InitialUEMessage carrying a NAS
// Registration Request creates a UE context in UDSF and immediately
// emits a NAS Registration Reject (5GMM cause #11, "PLMN not
// allowed" — honest placeholder until 5G-AKA orchestration lands in
// slice 2b). The state-machine wiring is in place via
// platform/fsm.PersistentDispatcher; the FSM today has exactly two
// reachable states (REGISTRATION-INITIATED → REGISTRATION-REJECTED).
//
// # Why the substrate matters even for a one-shot reject
//
// Two reasons:
//
//  1. **Per-UE state in UDSF is the project's load-bearing invariant.**
//     Even a registration that the AMF rejects is recorded — the
//     audit + idempotency expectations are the same whether the
//     procedure succeeds or fails. Building the persistence path
//     first means slice 2b only adds new states/transitions, not new
//     plumbing.
//
//  2. **PersistentDispatcher's per-entity in-process lock + UDSF
//     read-handle-write loop must be exercised end-to-end** before
//     we wire timers and AUSF callbacks on top. Slice 2a is the
//     smallest commit that does that.
//
// # AMF_UE_NGAP_ID allocation
//
// AMF_UE_NGAP_ID is the UDSF record-ID for per-UE state and is what
// peer AMF replicas use to look up the context on failover (the gNB
// echoes the original AMF-allocated ID on every UplinkNASTransport
// after InitialContextSetup, see TS 38.413 §8.3.1). For
// uniqueness-across-pods the ID is allocated as
// `crypto/rand.Int(0..2^40)` — birthday-paradox safe to ~1M
// concurrent UEs, much more than realistic load per AMF set, and
// avoids the per-allocation etcd round-trip that a global counter
// would cost on the registration hot path.
package gmm
