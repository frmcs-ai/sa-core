// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package dccf is the MMT Studio Core DCCF — the Data Collection
// Coordination Function (TS 23.288, TS 29.574).
//
// Status: **live (slice 1)** — Ndccf_DataManagement Subscribe /
// Unsubscribe (TS 29.574 §4.2.2.2 / §4.2.2.3) are implemented in
// internal/server and wired through app.go. app_test.go exercises the
// subscription lifecycle including replica failover.
//
// # Surface
//
//   - Ndccf_DataManagement Subscribe (TS 29.574 §4.2.2.2) — a consumer
//     subscribes to data via the DCCF, which coordinates the
//     collection. **Implemented.**
//   - Unsubscribe (§4.2.2.3) — delete the subscription. **Implemented.**
//   - Collect-once data plane: a data source (an NF, or the OTel→3GPP
//     bridge in platform/telemetry) pushes OAM load samples (TS 23.288
//     §6.2.3.2) to POST /collected-data, and a consumer (the NWDAF
//     AnLF) retrieves them via Ndccf_DataManagement_Fetch (TS 29.574
//     §4.2.2.5) at GET /collected-data/{nfType}. **Implemented.**
//   - MFAF fan-out on ingest (TS 23.288 §5A.3.2 — data delivery via a
//     messaging framework): when DCCF_MFAF_ENDPOINT +
//     DCCF_MFAF_TRANSREF are set, every ingested datum is also handed
//     to the MFAF (internal/server/mfaf.go), which delivers it to the
//     notification endpoints of the referenced Nmfaf_3daDataManagement
//     configuration. Async + best-effort — the MFAF being down never
//     fails or delays ingest. 3GPP does not standardise the
//     datum-into-the-messaging-framework leg, so the DCCF consumes the
//     MFAF's own fan-out resource (POST
//     /configurations/{transRefId}/notify). **Implemented.**
//   - The analytics-subscription variant is a later slice, and the
//     DCCF does not yet auto-create the MFAF configuration from its
//     own data subscriptions (the transRefId is operator-provided).
//
// # Role in the AI-native data fabric
//
// The DCCF is the single coordination point for data collection: NWDAF
// and other consumers go through it rather than hitting every data
// source directly, so a datum is collected once and fanned out to many
// consumers. The collected-data resource realises this concretely — NF
// telemetry (from OpenTelemetry, via platform/telemetry) lands here once
// and the NWDAF fetches it to compute analytics. See
// docs/telemetry-analytics.md and docs/ai-native-architecture.md.
//
// # State posture
//
// Data subscriptions and the collected-data windows live in UDSF
// (realm=dccf, storage=data-subscriptions / collected-data) so any DCCF
// replica serves the Unsubscribe/Fetch for data a killed peer handled
// (the Phase-3 hinge pattern). Collected windows are TTL'd and bounded.
package dccf
