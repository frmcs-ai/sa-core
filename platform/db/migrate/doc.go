// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package migrate runs versioned SQL migrations against the
// substrate's Postgres backend.
//
// Built on github.com/golang-migrate/migrate/v4 with the iofs source
// (so each NF can embed its migration set into its binary via
// //go:embed) and the postgres driver (using pgx via the stdlib
// database/sql shim, so we keep ONE Postgres driver across the
// whole codebase rather than dragging lib/pq alongside pgx).
//
// Typical wiring:
//
//	//go:embed migrations/*.sql
//	var migrations embed.FS
//
//	runner, _ := migrate.New(migrate.Config{DSN: pgDSN}, migrations, "migrations")
//	lifecycle.Register(runner)  // applies Up() at process start
//
// Migration files follow golang-migrate's convention:
//
//	000001_init.up.sql / 000001_init.down.sql
//	000002_add_x.up.sql / 000002_add_x.down.sql
//	...
//
// The package treats Up as the default, lifecycle-driven operation;
// Down is exposed for tests and operator-controlled rollbacks but is
// never invoked automatically.
package migrate
