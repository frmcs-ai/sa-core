// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package timers carries the 3GPP timer DURATIONS and the GPRS-timer
// WIRE CODEC — nothing else.
//
// PDF-verified constants per TS 24.501 §10.2 (Tables 10.2.1 / 10.2.2)
// live in defs.go. The GPRS-Timer-2 and GPRS-Timer-3 single-octet
// encoders per TS 24.008 §10.5.7.4 / §10.5.7.4a live in gprstimer.go.
//
// Notably ABSENT — by design:
//
//   - A stateful timer manager. The reference repo's libs/timers had
//     an in-memory map[name+ueID]→*time.Timer keyed on a single
//     process. That is a stateless-architecture violation: a pod
//     restart drops every armed timer, breaking T3550 / T3560 / etc.
//     mid-procedure. The correct runtime for per-UE timers persists
//     them in UDSF (TTL-bound), with a leader-elected tick worker
//     (platform/leader) dispatching expiries — that lands as a
//     platform/scheduler when the AMF (Phase 3) actually needs it.
//
//   - Any callback registry. Same reason: callbacks pinned to a
//     specific replica can't survive failover.
//
// This package is therefore pure data: durations to arm, byte-codec
// helpers to put on the wire. Callers either use the constants
// directly (in-process state machines under platform/fsm) or pass
// them to the future platform/scheduler.
package timers
