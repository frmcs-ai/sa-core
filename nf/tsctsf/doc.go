// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package tsctsf is the MMT Studio Core TSCTSF — the Time-Sensitive
// Communication and Time Synchronization Function (TS 23.501, TS
// 29.565).
//
// Status: **live (slice 1)** — Ntsctsf_TimeSynchronization
// ConfigCreate/ConfigDelete (TS 29.565 §5.2.2) are implemented in
// internal/server and wired through app.go. app_test.go exercises the
// subscription lifecycle including replica failover.
//
// # Surface
//
//   - Ntsctsf_TimeSynchronization ConfigCreate (TS 29.565 §5.2.2.2) —
//     a consumer subscribes the (g)PTP time-sync service for a set of
//     UEs on a DNN. **Implemented.**
//   - Ntsctsf_TimeSynchronization ConfigDelete (§5.2.2.7.2) — delete
//     the subscription. **Implemented.**
//   - Ntsctsf_QoSandTSCAssistance Create/Delete (TS 29.565 §5.3.2)
//     — a TSC application-session for time-sensitive QoS + assistance,
//     in UDSF (storage=tsc-appsessions). **Implemented.** The Ntsctsf_ASTI
//     service, the Npcf_PolicyAuthorization fan-out to the PCF, and the
//     (g)PTP grandmaster wiring are later slices.
//
// # State posture
//
// Time-sync exposure subscriptions live in UDSF (realm=tsctsf,
// storage=timesync-subs) so any TSCTSF replica can serve the
// ConfigDelete for a subscription a killed peer created (the Phase-3
// hinge pattern).
package tsctsf
