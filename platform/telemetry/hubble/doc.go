// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package hubble is the eBPF (Cilium/Hubble) OAM telemetry source for
// the analytics plane. It turns kernel-level L3–L7 flow observations
// into the same LoadSample the DCCF collects once (TS 23.288 §6.2.3.2 —
// data collection from OAM), so the NWDAF gets a second, app-agnostic
// view of NF health alongside the in-process telemetry.Reporter.
//
// # What is in-repo vs the cluster boundary
//
// The reusable, tested core is here: the Flow abstraction, the windowed
// Aggregator that maps flows → per-NF LoadSample (load ≈ flow
// intensity, dropRate = dropped/total), and the push to a telemetry
// Sink (the DCCF). The production FlowSource is a Hubble Relay gRPC
// client (Cilium's observer API) — that transport is cluster-specific
// and pulls in the Cilium API + gRPC, so it is a deployment-time
// adapter behind the FlowSource interface rather than vendored here.
// See docs/telemetry-analytics.md.
package hubble
