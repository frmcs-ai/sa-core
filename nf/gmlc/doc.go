// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package gmlc is the MMT Studio Core GMLC — the Gateway Mobile
// Location Centre (TS 23.273, TS 29.515).
//
// Status: **live (slice 1)** — Ngmlc_Location ProvideLocation
// (TS 29.515 §5.2.2.2) is implemented in internal/server and wired
// through app.go. app_test.go proves the stateless posture: any
// replica answers the query after a peer is killed.
//
// # Surface
//
//   - Ngmlc_Location ProvideLocation (TS 29.515 §5.2.2.2) — a consumer
//     (NEF/AMF/NWDAF) asks for the current location of a target UE;
//     the GMLC returns a geographic estimate. **Implemented.**
//     Deferred-location (LDR) subscriptions, LocationUpdate/Cancel,
//     EventNotify and the group-of-UEs variants are later slices.
//
// # State posture
//
// ProvideLocation is stateless by construction (a pure
// request/response, no external store). Deferred-location subscriptions
// live in UDSF (realm=gmlc, storage=loc-update-subs) so any replica
// serves the cancel for a subscription a killed peer created. The
// positioning core is a deterministic stub; a real GMLC fans out to
// the LMF (Nlmf_Location) and serving AMF (that downstream fan-out is
// a later slice).
package gmlc
