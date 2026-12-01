// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package migrate_test

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/makemytechnology/mmt-studio-core/platform/db/migrate"
)

//go:embed testdata/migrations/*.sql
var testMigrations embed.FS

const migrationSubPath = "testdata/migrations"

func startPostgres(t *testing.T, ctx context.Context) (dsn string, teardown func()) {
	t.Helper()
	container, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_migrate_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres (Docker?): %v", err)
	}
	dsn, err = container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("get DSN: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(container) }
}

func newRunner(t *testing.T, dsn string) *migrate.Runner {
	t.Helper()
	r, err := migrate.New(migrate.Config{DSN: dsn}, testMigrations, migrationSubPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

// tableExists pings the public schema for a relation.
func tableExists(t *testing.T, dsn, name string) bool {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	var exists bool
	err = db.QueryRow(
		"SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name=$1)",
		name,
	).Scan(&exists)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	return exists
}

func colExists(t *testing.T, dsn, table, col string) bool {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	var exists bool
	err = db.QueryRow(
		"SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name=$1 AND column_name=$2)",
		table, col,
	).Scan(&exists)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	return exists
}

func TestRunner_StartAppliesAllMigrations(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	r := newRunner(t, dsn)
	if err := r.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = r.Stop(ctx) }()

	if !tableExists(t, dsn, "mmt_migrate_test_widgets") {
		t.Error("Start should have created the widgets table")
	}
	if !colExists(t, dsn, "mmt_migrate_test_widgets", "color") {
		t.Error("Start should have applied 000002_add_color")
	}

	v, dirty, err := r.Version()
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if dirty {
		t.Error("Version should not be dirty after clean Up")
	}
	if v != 2 {
		t.Errorf("Version=%d, want 2", v)
	}
}

func TestRunner_DownOne(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	r := newRunner(t, dsn)
	if err := r.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = r.Stop(ctx) }()

	if err := r.Down(1); err != nil {
		t.Fatalf("Down 1: %v", err)
	}
	if colExists(t, dsn, "mmt_migrate_test_widgets", "color") {
		t.Error("color column should have been dropped by Down 1")
	}
	v, _, _ := r.Version()
	if v != 1 {
		t.Errorf("Version after Down 1=%d, want 1", v)
	}
}

func TestRunner_DownAllRollsBackEverything(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	r := newRunner(t, dsn)
	if err := r.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = r.Stop(ctx) }()

	if err := r.DownAll(); err != nil {
		t.Fatalf("DownAll: %v", err)
	}
	if tableExists(t, dsn, "mmt_migrate_test_widgets") {
		t.Error("DownAll should have dropped the widgets table")
	}
	v, _, _ := r.Version()
	if v != 0 {
		t.Errorf("Version after DownAll=%d, want 0", v)
	}
}

func TestRunner_StartIsIdempotentlyUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	// First Start: applies migrations.
	r1 := newRunner(t, dsn)
	if err := r1.Start(ctx); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	_ = r1.Stop(ctx)

	// Second Start (fresh Runner, same DB): nothing to apply, Up should
	// be a no-op (migratelib.ErrNoChange swallowed).
	r2 := newRunner(t, dsn)
	if err := r2.Start(ctx); err != nil {
		t.Fatalf("second Start (no-op Up): %v", err)
	}
	defer func() { _ = r2.Stop(ctx) }()
	v, _, _ := r2.Version()
	if v != 2 {
		t.Errorf("Version on second Start=%d, want 2", v)
	}
}

func TestRunner_StopIsIdempotent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	r := newRunner(t, dsn)
	if err := r.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := r.Stop(ctx); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if err := r.Stop(ctx); err != nil {
		t.Errorf("second Stop should be no-op, got %v", err)
	}
}

func TestRunner_VersionBeforeStart(t *testing.T) {
	r, err := migrate.New(migrate.Config{DSN: "postgres://x:y@127.0.0.1/z?sslmode=disable"},
		testMigrations, migrationSubPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := r.Version(); !errors.Is(err, migrate.ErrNotStarted) {
		t.Errorf("Version before Start=%v, want ErrNotStarted", err)
	}
	if err := r.Down(1); !errors.Is(err, migrate.ErrNotStarted) {
		t.Errorf("Down before Start=%v, want ErrNotStarted", err)
	}
}

func TestNew_Validate(t *testing.T) {
	if _, err := migrate.New(migrate.Config{}, testMigrations, migrationSubPath); err == nil {
		t.Error("empty DSN should fail")
	}
	if _, err := migrate.New(migrate.Config{DSN: "postgres://x"}, nil, migrationSubPath); err == nil {
		t.Error("nil source FS should fail")
	}
	if _, err := migrate.New(migrate.Config{DSN: "postgres://x"}, testMigrations, ""); err == nil {
		t.Error("empty source path should fail")
	}
}
