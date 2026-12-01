// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package udsf is the 3GPP Unstructured Data Storage Function (UDSF)
// NF.
//
// Surface: the Nudsf_DataRepository service per TS 29.598 §5.2 +
// §6.1.3.3, curated to the Phase-1 record-level CRUD subset (see
// codecs/api/sbi/REL19/TS29598_Nudsf_DataRepository.yaml).
//
// Storage: Valkey via the redis/go-redis protocol — the UDSF is the
// ONLY component in the system that speaks Valkey. Every other NF
// reaches state through this HTTP surface.
//
// Layout:
//
//	cmd/udsf/main.go             entry point (binary)
//	nf/udsf/internal/store       Storage interface + Valkey impl
//	nf/udsf/internal/server      HTTP handlers implementing the
//	                             chi-server interface generated from
//	                             the curated Nudsf OpenAPI YAML
package udsf
