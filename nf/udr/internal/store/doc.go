// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package store is the UDR's persistence layer.
//
// Exposes a Storage interface that the HTTP handlers in
// nf/udr/internal/server depend on. The only production
// implementation is Postgres-backed via platform/db's pgxpool.
//
// Mirrors the wire schema (TS 29.505 §5.4.2.2 — Type:
// AuthenticationSubscription) one-to-one — the store layer holds
// no auth logic; that lives in nf/udm. UDR just stores and retrieves.
package store
