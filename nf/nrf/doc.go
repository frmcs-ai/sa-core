// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nrf is the MMT Studio Core Network Repository Function
// (TS 23.501 §6.2.6, TS 29.510). NF profiles are persisted in
// Postgres and queried by the AMF / SMF / etc. to discover peer NFs.
//
// # NF profile storage
//
// The registry lives in the `nf_profile` table — NRF data is
// operational metadata (not UE / session state), so it stays in
// Postgres rather than UDSF, same rationale as UDR housing
// subscriber rows. The UE/session-state-only rule applies to
// control-plane NFs that serve UEs; the NRF's own data has a
// fundamentally different access pattern (point-in-time lookup +
// type-filtered scan).
//
// # Stateless posture
//
// The NRF pod is stateless because every operational fact lives in
// Postgres. Killing the pod and rescheduling causes no UE-visible
// service loss — peer NFs hit a brief 5xx during the failover
// window and retry. The Postgres CNPG cluster is the durable
// quorum.
//
// # Slice 1 scope (this package today)
//
// NFManagement only — Register, full-update Put, JSON-Patch
// Update (heartbeat hot path), Deregister, Get, List. NFDiscovery
// (TS 29.510 §6.2) and OAuth2 AccessToken (§6.3) land in subsequent
// slices.
package nrf
