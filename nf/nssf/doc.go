// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nssf is the MMT Studio Core Network Slice Selection
// Function (TS 23.501 §6.2.10, TS 29.531). It maps
// (TAI, requested S-NSSAI, subscribed S-NSSAI) tuples to the set of
// AllowedSnssais and an optional target AMF Set re-anchor hint.
//
// # Stateless posture
//
// The NSSF is the simplest control-plane NF in the project: it
// holds NO per-UE state — every request is a pure function of the
// input parameters and the operator's slice-mapping policy.
// Policy is loaded from a YAML config file at startup; reload on
// SIGHUP would be a future feature.
//
// Killing the pod loses nothing. Peer pods serving the same
// PLMN load identical policy and return identical answers.
//
// # Slice 1 scope (this package today)
//
// Only the AMF-mobility-registration NSSelection sub-flow
// (TS 29.531 §5.2.2.2.2) is implemented. The other request scenarios
// (PDU session establishment, UE configuration update, PDN
// connection establishment, slice mapping retrieval) layer
// additional request fields onto the same endpoint and land in
// follow-up slices.
package nssf
