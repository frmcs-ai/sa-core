// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package db is the substrate's PostgreSQL connection-pool wrapper.
//
// Wraps github.com/jackc/pgx/v5/pgxpool with:
//
//   - Typed Config loaded from env vars (PG_DSN required; everything
//     else has a sensible default).
//   - lifecycle.Component contract — Start opens the pool and pings,
//     Stop drains and closes.
//   - health.CheckFunc-compatible Check method so the pool can be
//     registered against /readyz with one line.
//
// Per the implementation contract, PostgreSQL is the single durable
// backend. There is no SQLite fallback. NFs that read/write the UDR
// reach for this package — there is no second code path.
//
// Schema and migrations are NOT this package's concern; they belong
// in db/migrate (forthcoming) or in a higher-level repository
// package. db is the connection layer only.
package db
