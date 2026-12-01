// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package chf is the MMT Studio Core CHF — the Charging Function
// (TS 23.501 §6.2.13, TS 32.240, TS 32.290, TS 32.291).
//
// Status: **live (slice 1)** — the SMF-facing Nchf_ConvergedCharging
// Create/Update/Release online-quota path is implemented in
// internal/server, wired through app.go, and exercised end-to-end
// (including replica failover) in app_test.go.
//
// # Surface
//
//   - Nchf_ConvergedCharging (TS 32.291 §5.2.2) — the charging-data
//     session lifecycle: Create (§5.2.2.2) opens a session and grants
//     online quota per rating group; Update (§5.2.2.3) accounts used
//     units and re-grants; Release (§5.2.2.4) does final accounting
//     and closes. The SMF is the consumer. **Implemented.**
//   - Online quota engine (TS 32.291 §6.1.3.2): per-rating-group
//     granted/used tracking with a validity window; quota is granted up
//     to a per-session credit ceiling (the prepaid-balance analogue —
//     real balances are BSS-owned) and QUOTA_LIMIT_REACHED
//     (§6.1.6.3.14) is returned once the ceiling is hit. Release writes
//     a final CDR (§6.1) to UDSF (storage=cdrs) for downstream export.
//   - Nchf_ConvergedCharging Notify (§5.2.2.5, CHF-initiated),
//     offline-only CDR export (TS 32.290), and Nchf_SpendingLimitControl
//     (TS 29.594 §5.3, PCF-facing) — later slices.
//
// # State posture
//
// Follows the Phase-3 hinge pattern: zero authoritative in-memory
// state. Every charging session, granted-unit balance, and rolling
// counter lives in UDSF (realm=chf) so any CHF pod can be killed
// and the SMF's next CCR-Update lands on a peer replica with no
// service loss and no double-debit.
//
// # External integration
//
// CHF events flow out to the BSS via the mediation layer in the
// sibling repo `../mmt-studio-bss-oss/impl/bss/charging-mediation/`,
// which translates Nchf into TMF635 (usage), TMF654 (prepay
// balance), TMF677 (usage consumption), and TMF678 (customer
// bill). CHF itself is BSS-agnostic — the mediation layer owns
// the mapping.
package chf
