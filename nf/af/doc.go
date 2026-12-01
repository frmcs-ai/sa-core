// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package af is the MMT Studio Core AF — the Application Function
// (TS 23.501 §6.2.10, TS 29.514).
//
// Status: **live (slice 1)** — the AF consumes Npcf_PolicyAuthorization
// (Create + Delete) against nf/pcf. A northbound application-facing
// trigger API (internal/server) maps a QoS request into an
// AppSessionContext, drives the PCF, and persists the AF-local record
// in UDSF; internal/client wraps the PCF. app_test.go exercises the
// whole AF→PCF→UDSF path including replica failover.
//
// # Surface
//
//   - Npcf_PolicyAuthorization (TS 29.514 §4.2) — the AF requests
//     application-level QoS authorization from the PCF (Create §4.2.2,
//     Delete §4.2.4), which the PCF folds into the SM policy decisions
//     the SMF enforces. This is the north/south bookend to the
//     Npcf_SMPolicyControl surface already served by nf/pcf.
//     **Implemented (consumer side): Create (§4.2.2), Update (§4.2.3,
//     PATCH), Delete (§4.2.4).** Event
//     subscription/notification, and Naf_EventExposure (TS 29.517) are
//     later slices.
//
//     The northbound QoSRequest accepts per-media "flows" (5-tuples +
//     per-flow bandwidth); each becomes a MediaSubComponent
//     (TS 29.514 §5.6.2.8) whose fDescs carries an IPFilterRule flow
//     description (FlowDescription, §5.6.3.2), from which the
//     PCF derives one dynamic PCC rule per flow. Requests without
//     flows keep the legacy bandwidth-only media component
//     byte-identically.
//
// # State posture
//
// Follows the Phase-3 hinge pattern: zero authoritative in-memory
// state. Each application session's authorization context lives in
// UDSF (realm=af) keyed by the PCF-returned app-session ID, so any
// AF pod can be killed and a peer serves the next update/delete.
//
// # External integration
//
// The AF is the 5G Core's northbound edge: it fronts operator or
// third-party application demand (via NEF for external ASPs, or
// directly for trusted in-PLMN AFs) and translates it into PCF
// policy authorization. Business-facing exposure (TMF641 service
// ordering, TMF signals) is owned by the sibling BSS/OSS repo, not
// the AF itself — the AF speaks only 3GPP SBI.
package af
