// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package telemetry is the OpenTelemetry → 3GPP analytics bridge. It
// lets the core's cloud-native telemetry feed the NWDAF's analytics
// plane as "OAM data" (TS 23.288 §6.2.3.2 — data collection from OAM
// performance data) without inventing a parallel data model.
//
// The design keeps the 3GPP data model canonical and OpenTelemetry as
// the collection/transport substrate:
//
//   - semconv.go defines the 5G semantic-convention attribute keys that
//     bridge OTel resource/metric attributes to 3GPP identifiers
//     (NF type, NF instance id, PLMN, S-NSSAI). By construction these
//     carry no subscriber identity (no SUPI/PEI) — load telemetry is
//     aggregate, so there is nothing to redact and metric cardinality
//     stays bounded.
//   - LoadSample is the canonical unit an NF reports and the DCCF
//     collects-once: an NF load observation (0..100), the input to
//     NWDAF NF load analytics (TS 23.288 §6.5).
//   - Reporter is the NF-side producer: it records an OTel gauge
//     (fivegc.nf.load) AND submits the sample to a Sink (in production
//     the DCCF's collected-data endpoint — "collect once, fan out").
//
// Flow: NF → Reporter → {OTel gauge for ops dashboards} + {DCCF for the
// analytics plane} → NWDAF AnLF computes NF load analytics from the
// collected samples.
package telemetry
