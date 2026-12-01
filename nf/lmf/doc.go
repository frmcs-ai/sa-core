// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package lmf is the MMT Studio Core LMF — the Location Management
// Function (TS 23.273, TS 29.572).
//
// Status: **live** — Nlmf_Location DetermineLocation (TS 29.572
// §5.2.2.2) is implemented in internal/server, backed by a real
// positioning engine (internal/positioning), and wired through app.go.
// app_test.go proves both the stateless posture (any replica answers
// after a peer is killed) and the engine end-to-end (Multi-RTT
// trilateration recovers a known point over SBI).
//
// # Surface
//
//   - Nlmf_Location DetermineLocation (TS 29.572 §5.2.2.2) — the AMF
//     (or a GMLC via the AMF) asks the LMF to determine the location
//     of a target UE; the LMF returns a geographic estimate (a GAD
//     point, with an uncertainty circle when the engine produced one).
//     **Implemented.** Deferred-location subscriptions, cancel, and
//     the Nlmf_Broadcast service are later slices.
//
// # Positioning engine
//
// internal/positioning is a pure, deterministic geometry engine
// implementing the NG-RAN positioning methods of TS 38.305 §8 — NR
// E-CID (§8.9), Multi-RTT (§8.10), DL/UL-TDOA (§8.12/§8.13), DL-AoD
// (§8.11), UL-AoA (§8.14), Assisted GNSS (§8.1) and inverse-variance
// method fusion — anchored on a static, operator-provisioned gNB
// geometry registry (LMF_GNB_SITES). It computes a position from
// radio measurements; the wire transports that deliver those
// measurements (NRPPa to the NG-RAN, TS 38.455; LPP to the UE,
// TS 37.355) are outside the SBI boundary and are a later slice.
// DetermineLocation accepts an optional "measurements" extension so
// the engine is exercisable end-to-end over SBI today; with neither
// measurements nor provisioned geometry it returns a stable per-UE
// cell-level stub.
//
// The engine also carries the PRS (Positioning Reference Signal)
// configuration (TS 38.211 §7.4.1.7, LMF_PRS_RESOURCES) the LMF would
// distribute to gNBs over NRPPa and to UEs as LPP assistance data —
// provisioned reference data, validated/clamped against the §7.4.1.7
// constraints (periodicity, comb size, K_PRS·L_PRS ≤ 12, bandwidth) at
// construction and held read-only per gNB.
//
// # State posture
//
// Stateless by construction: DetermineLocation is a pure
// request/response with no per-request server state, and the gNB
// registry is read-only reference data — so the LMF needs no external
// store and any replica can serve any request.
package lmf
