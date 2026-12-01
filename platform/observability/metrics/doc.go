// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package metrics provides a Prometheus registry preloaded with Go
// runtime and process collectors, plus an HTTP handler at /metrics.
//
// Naming convention for NF-emitted metrics:
//
//	mmt_<package>_<metric>_<unit>{nf="<nf>",instance="<pod>",...}
//
//	mmt_amf_registration_total{plmn="00101"}
//	mmt_smf_pfcp_session_active{upf="upf-0"}
//	mmt_db_query_duration_seconds{op="select",table="auth_subscription"}
//
// Keep label cardinality bounded — never label by SUPI, GUTI, or any
// per-subscriber identifier. Use the oam/pm module's higher-level
// 3GPP-named PM counters for subscriber-facing KPIs (TS 28.552).
package metrics
