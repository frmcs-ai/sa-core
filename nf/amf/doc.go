// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package amf is the MMT Studio Core AMF — the Access and Mobility
// Management Function (TS 23.501 §6.2.2, TS 38.413, TS 24.501).
//
// Architectural posture: this is the Phase 3 *hinge* per
// docs/implementation-plan.md. The pod holds **no authoritative
// in-memory UE/gNB state** — every record lives in the UDSF
// (TS 29.598) so killing a pod and re-routing the gNB association to
// a peer replica yields zero UE-visible service loss.
//
// # Slice 1 scope (this package today)
//
// The first commit ships a vertical slice through the simplest
// gNB↔AMF interaction:
//
//   - SCTP/NGAP transport — wire-format-compatible TCP framing for
//     in-process tests; raw-syscall SCTP for production lands in a
//     follow-up commit (see internal/ngap/transport.go).
//   - NG Setup procedure (TS 38.413 §8.7.1) — Initial Setup and
//     re-Setup, both idempotent: the per-gNB record is overwritten
//     on each successful run, preserving RegisteredAt across pod
//     boundaries.
//   - Per-gNB context in UDSF — realm=amf storage=gnb-ctx, keyed by
//     the gNB's GlobalGNBID hex string. NG Setup re-runs on a peer
//     AMF after pod death read the existing record and accept the
//     re-setup cleanly.
//
// # Out of scope until later slices
//
//   - UE-side procedures: Initial Registration, Service Request,
//     Deregistration, Paging, Mobility (NGAP §8.2 / §8.3 / §8.4 /
//     §8.6, NAS-5GMM §5).
//   - PDU Session procedures (NGAP §8.2 — SMF callback path).
//   - NAS security context lifecycle (TS 33.501).
//   - Persistent NAS timers via platform/scheduler.
//   - Inbound Namf SBI hosting — the AMF currently has no SBI server;
//     it only consumes Nausf / Nudm / Nnrf as a client. Inbound
//     Namf_Communication / Namf_EventExposure land when SMF needs
//     N1N2MessageTransfer or external NFs need event subscriptions.
//
// # Composition
//
// App composes substrate components via platform/lifecycle:
//   - platform/state.Client (Nudsf data path)
//   - internal/ngap.Server (gNB-facing NGAP listener)
//   - probe HTTP server (/healthz, /readyz aggregating UDSF reachability)
//   - metrics HTTP server (/metrics)
//
// Start order is deterministic; Stop order is the reverse. A start
// failure rolls back any components already up. SIGTERM / SIGINT
// triggers graceful shutdown.
package amf
