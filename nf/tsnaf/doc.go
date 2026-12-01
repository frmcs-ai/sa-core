// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package tsnaf is the MMT Studio Core TSN AF — the Time-Sensitive
// Networking Application Function (TS 23.501 §5.28, TS 29.565 §5.3,
// TS 29.514).
//
// Status: **live (slice 1)** — the TSN AF consumes
// Npcf_PolicyAuthorization (Create + Delete) against nf/pcf to
// authorise per-port TSN/TSC bridge QoS. A northbound bridge API
// (internal/server) maps a bridge port into an AppSessionContext and
// drives the PCF; internal/client wraps the PCF. app_test.go exercises
// the whole TSN-AF→PCF→UDSF path including replica failover.
//
// # Surface
//
//   - Npcf_PolicyAuthorization (TS 29.514 §4.2) — the TSN AF requests
//     application-level QoS authorization from the PCF for a bridge
//     port's time-sensitive traffic (the TSC QoS the TSCTSF assists,
//     TS 29.565 §5.3). **Implemented (consumer side): Create, Update (PATCH),
//     Delete.** The CNC/802.1Qcc bridge/port management container tree
//     (non-3GPP) and the 5GS-as-a-bridge model are later slices.
//
// # State posture
//
// TSN bridge session records (the northbound request + the PCF
// app-session ID opened for it) live in UDSF (realm=tsnaf,
// storage=bridge-sessions) so any TSN AF replica can tear down a
// bridge a killed peer created (the Phase-3 hinge pattern). The TSN AF
// is an AF specialisation and registers with the NRF as NF type AF.
package tsnaf
