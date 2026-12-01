// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package telemetry

// 5G semantic conventions — the attribute keys that bridge
// OpenTelemetry resource/metric attributes to 3GPP identifiers. Using
// a stable, namespaced convention keeps the telemetry portable and lets
// the NWDAF/DCCF map an OTel signal back to the NF it came from.
//
// Deliberately absent: any subscriber identifier (SUPI/PEI/GPSI). NF
// load telemetry is aggregate per NF, so there is no PII to redact and
// per-UE cardinality never lands on the metric path (per-UE data
// belongs on sampled traces/events, not metrics).
const (
	// AttrNFType is the 3GPP NF type (e.g. "AMF", "SMF", "UPF"),
	// TS 29.510 §6.1.6.3.3 NFType.
	AttrNFType = "fivegc.nf.type"
	// AttrNFInstanceID is the NF Instance Id (UUID), TS 29.571.
	AttrNFInstanceID = "fivegc.nf.instance_id"
	// AttrPLMNID is the serving PLMN Id (MCC+MNC), TS 23.003 §2.2.
	AttrPLMNID = "fivegc.plmn_id"
	// AttrSNSSAI is the S-NSSAI ("sst" or "sst-sd"), TS 23.003 §28.4.2.
	AttrSNSSAI = "fivegc.snssai"
)

// MetricNFLoad is the OTel instrument name for an NF's load level
// (percent, 0..100). It is the observable that feeds NWDAF NF load
// analytics (TS 23.288 §6.5).
const MetricNFLoad = "fivegc.nf.load"
