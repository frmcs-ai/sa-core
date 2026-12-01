// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package mfaf is the MMT Studio Core MFAF — the Messaging Framework
// Adaptor Function (TS 23.288, TS 29.576).
//
// Status: **live (slice 1)** — Nmfaf_3daDataManagement Configure /
// Deconfigure (TS 29.576 §4.2.2.2 / §4.2.2.3) are implemented in
// internal/server and wired through app.go. app_test.go exercises the
// configuration lifecycle including replica failover.
//
// # Surface
//
//   - Nmfaf_3daDataManagement Configure (TS 29.576 §4.2.2.2) — the
//     DCCF configures how the MFAF maps a collected stream onto
//     consumer notifications. **Implemented.**
//   - Deconfigure (§4.2.2.3) — remove the configuration. **Implemented.**
//   - Fan-out delivery (Nmfaf_3caDataManagement_Notify): POST
//     /configurations/{transRefId}/notify delivers one datum to every
//     consumer notification target in that configuration — "collected
//     once, delivered to many" — concurrently, best-effort, reporting
//     how many consumers were reached. **Implemented.** This resource
//     is also the MFAF's data-receiving surface: 3GPP leaves how data
//     enters the messaging framework unstandardised (TS 23.288
//     §5A.3.2), and the DCCF's ingest fan-out
//     (nf/dccf/internal/server/mfaf.go) POSTs each collected datum
//     here.
//
// # Role in the AI-native data fabric
//
// The MFAF is the fan-out adaptor: it maps one collected data/analytics
// stream (coordinated by the DCCF) onto many consumer notifications
// with transport + format adaptation, so a datum is collected once and
// delivered to many. See docs/ai-native-architecture.md.
//
// # State posture
//
// Configurations live in UDSF (realm=mfaf, storage=configurations) so
// any MFAF replica serves the Deconfigure for a config a killed peer
// created (the Phase-3 hinge pattern).
package mfaf
