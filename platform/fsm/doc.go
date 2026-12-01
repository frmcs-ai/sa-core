// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package fsm is a single-goroutine event-loop state machine for
// IN-PROCESS state only.
//
// Mission-critical 3GPP specs (TS 24.501 5GMM, TS 24.229 IMS,
// TS 24.379 MCPTT call control) model protocol behaviour as state
// machines driven by received messages, user actions, and timer
// expiries. fsm.Machine provides the single-goroutine event loop
// that lets a Handler treat all of those uniformly without locks.
//
// # When to use *Machine
//
//   - Process-scoped NF lifecycle ("starting / ready / draining /
//     stopped").
//   - Leader-elected periodic workers — the leader replica owns one
//     Machine; on stepdown its goroutine exits.
//   - In-test simulations of a UE or a peer NF.
//
// # When NOT to use *Machine
//
//   - Per-UE state (registration, authentication, mobility).
//   - Per-session state (PDU session, IMS dialog).
//   - Anything that MUST survive pod death.
//
// *Machine holds State in memory and Timers in an in-memory
// time.Timer table. A pod restart drops both — that's correct for
// process-scoped state, fatal for per-entity state.
//
// For per-entity state the runtime is different: state lives in UDSF
// (platform/state), the Handler is called stateless on each event,
// and Action.Timers are persisted as UDSF records with TTL that a
// leader-elected tick worker dispatches on expiry. That runtime is
// fsm.PersistentDispatcher in persistent.go — reusing the SAME
// Handler / Event / Action / TimerOp types so a single rule set can
// be exercised from either runtime in tests.
//
// # Engine commitments honoured
//
// PersistentDispatcher stores state via the only state path
// (platform/state -> UDSF -> Valkey). The scheduler that fires
// persistent TimerOps is platform/scheduler (leader-elected via
// platform/leader -> etcd, timer records in UDSF). No second
// backend, no fallback.
package fsm
