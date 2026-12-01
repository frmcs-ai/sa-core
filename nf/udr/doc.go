// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package udr is the 3GPP Unified Data Repository NF.
//
// Phase-1 surface: the AuthenticationSubscription read + JSON-Patch
// write per TS 29.505 §5.2.2.2 + §6.1.6.2.7 — exactly enough for the
// UDM to mint Authentication Vectors via Milenage. The full Nudr
// surface (SubscriptionData, ApplicationData, PolicyData,
// ExposureData, AnalyticsData, OperatorSpecificData) lands as later
// curations of the YAML add operations.
//
// Storage: PostgreSQL via platform/db. Schema migrations are
// embedded under nf/udr/migrations/ and applied on Start by
// platform/db/migrate. UDR is the schema authority for subscriber
// auth data; no other NF writes these tables.
//
// Layout:
//
//	cmd/udr/main.go              entry point (binary)
//	nf/udr/internal/store        Storage interface + Postgres impl
//	nf/udr/internal/server       HTTP handlers implementing the
//	                             generated chi-server interface
//	nf/udr/migrations/*.sql      schema definitions
package udr
