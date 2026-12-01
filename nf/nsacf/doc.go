// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nsacf is the MMT Studio Core NSACF — the Network Slice
// Admission Control Function (TS 23.501 §5.15.11, TS 29.536).
//
// Status: **live (slice 1)** — Nnsacf_NSAC NumOfUEsUpdate (TS 29.536
// §5.2.2.2) is implemented in internal/server and wired through
// app.go. app_test.go exercises the admission-ceiling enforcement
// including replica failover of the per-slice counter.
//
// # Surface
//
//   - Nnsacf_NSAC NumOfUEsUpdate (TS 29.536 §5.2.2.2) — the AMF asks
//     the NSACF to increase/decrease the registered-UE count for one
//     or more S-NSSAIs; the NSACF enforces the per-slice maximum and
//     rejects (acuFailureList) once a slice is at its distinct-UE
//     capacity. The NSACF counts distinct registered UEs (a SUPI set
//     in UDSF), so re-admitting an already-admitted UE is idempotent
//     and a DECREASE removes that specific UE. **Implemented.**
//   - Nnsacf_NSAC NumOfPDUsUpdate (§5.2.2.3, the SMF-facing
//     PDU-session counterpart), LocalNumberUpdate, QuotaUpdate and the
//     Nnsacf_SliceEventExposure service are later slices.
//
// # State posture
//
// The per-S-NSSAI registered-UE counter lives in UDSF (realm=nsacf,
// storage=slice-counters — the per-slice admitted-SUPI set) so every NSACF replica enforces the same
// admission ceiling — after a pod dies a peer reads the same count and
// cannot admit a UE past the maximum (the Phase-3 hinge pattern, here
// guarding against double-admission). The counter is a raw per-slice
// tally in this slice; a real NSACF dedups by SUPI.
package nsacf
