// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package adrf is the MMT Studio Core ADRF — the Analytics Data
// Repository Function (TS 23.288, TS 29.575).
//
// Status: **live (slice 1)** — Nadrf_DataManagement Store / Retrieve /
// Delete (TS 29.575 §4.2.2.2 / §4.2.2.5 / §4.2.2.9) are implemented in
// internal/server and wired through app.go. app_test.go exercises the
// repository CRUD including replica failover.
//
// # Surface
//
//   - Nadrf_DataManagement StorageRequest (TS 29.575 §4.2.2.2) — store
//     a data/analytics record. **Implemented.**
//   - RetrievalRequest (§4.2.2.5) — retrieve a stored record.
//     **Implemented.**
//   - Delete (§4.2.2.9) — delete a record. **Implemented.**
//   - The subscription-based storage/retrieval notification paths and
//     the ML-model-management service are later slices.
//
// # Role in the AI-native data fabric
//
// The ADRF is the durable sink/source of the intelligence plane: the
// NWDAF (directly, or via the DCCF/MFAF) stores collected data and
// produced analytics here, and replays training/inference datasets
// from it. See docs/ai-native-architecture.md.
//
// # State posture
//
// Records live in UDSF (realm=adrf, storage=data-store-records) keyed
// by a server-assigned storeTransId, so any ADRF replica serves the
// retrieval/delete for a record a killed peer stored (the Phase-3
// hinge pattern).
package adrf
