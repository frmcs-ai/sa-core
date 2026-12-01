// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"sync"

	migratelib "github.com/golang-migrate/migrate/v4"
	pgxmigrate "github.com/golang-migrate/migrate/v4/database/postgres"
	iofssrc "github.com/golang-migrate/migrate/v4/source/iofs"

	// Register pgx as a database/sql driver so we don't pull in lib/pq.
	_ "github.com/jackc/pgx/v5/stdlib"
)

// ErrNotStarted is returned by Version / Status / Down if Start hasn't
// successfully run yet.
var ErrNotStarted = errors.New("migrate: runner not started")

// Config carries the DSN and migration source location. The fs.FS and
// path are passed at New time; the DSN is held in Config so callers
// share the same env-loading shape as the other platform packages.
type Config struct {
	// DSN is a libpq-style URL or key=value string consumed by the
	// pgx stdlib driver. The platform/db package's DSN is reused
	// here verbatim — there's no separate migration credential.
	DSN string
}

// Validate checks the DSN is present.
func (c Config) Validate() error {
	if c.DSN == "" {
		return errors.New("migrate: DSN is required")
	}
	return nil
}

// Runner is a lifecycle.Component that applies migrations on Start.
// Down / Version / Status are exposed for tests and operator use; the
// normal NF startup path only goes through Start (Up).
type Runner struct {
	cfg     Config
	src     fs.FS
	srcPath string

	mu       sync.RWMutex
	migrate  *migratelib.Migrate
	dbHandle *sql.DB
	started  bool
}

// New constructs a Runner. src is typically an //go:embed FS; srcPath
// is the subdirectory holding the *.sql files.
func New(cfg Config, src fs.FS, srcPath string) (*Runner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if src == nil {
		return nil, errors.New("migrate: source FS is nil")
	}
	if srcPath == "" {
		return nil, errors.New("migrate: source path is empty")
	}
	return &Runner{cfg: cfg, src: src, srcPath: srcPath}, nil
}

// Name implements lifecycle.Component.
func (r *Runner) Name() string { return "db-migrate" }

// Start opens a *sql.DB connection (pgx driver), applies all pending
// migrations via Up, and then CLOSES IT AGAIN.
//
// Nothing is held after Start returns. Migrations are a startup event,
// and a retained handle costs one permanent Postgres backend per pod
// for a process that will never migrate again — see the note at the
// close, which records how that showed up in production arithmetic.
// Version / Down / DownAll reopen on demand.
//
// Returns nil if every migration applied OR if there were no pending
// migrations (migrate.ErrNoChange is treated as success).
func (r *Runner) Start(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return errors.New("migrate: Start called twice")
	}

	db, err := sql.Open("pgx", r.cfg.DSN)
	if err != nil {
		return fmt.Errorf("migrate: open db: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return fmt.Errorf("migrate: ping db: %w", err)
	}

	drv, err := pgxmigrate.WithInstance(db, &pgxmigrate.Config{})
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("migrate: build postgres driver: %w", err)
	}

	src, err := iofssrc.New(r.src, r.srcPath)
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("migrate: open iofs source: %w", err)
	}

	m, err := migratelib.NewWithInstance("iofs", src, "postgres", drv)
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("migrate: instantiate: %w", err)
	}

	if err := m.Up(); err != nil && !errors.Is(err, migratelib.ErrNoChange) {
		// On Up failure, tear everything down so a retried Start can
		// re-open cleanly.
		_, _ = m.Close()
		_ = db.Close()
		return fmt.Errorf("migrate: apply Up: %w", err)
	}

	// RELEASE THE CONNECTION. Migrations are a startup event; holding
	// the handle afterwards costs one PERMANENT Postgres backend per
	// pod, for a process that will not migrate again.
	//
	// This was measured, not reasoned about. With PgBouncer in front of
	// the estate, pg_stat_activity still showed every NF pod holding
	// exactly one idle direct connection to its own database — nrf x3,
	// smf x3, udr x3 — alongside the pooler's. The pooler collapses the
	// RUNTIME fan-out; this handle quietly kept the startup fan-out, so
	// backends still scaled with pod count, just at 1 per pod instead
	// of PG_MAX_CONNS. At ~1,280 pods in a region that is ~1,280
	// permanent backends against a max_connections of 400 — the exact
	// problem the pooler was deployed to remove.
	//
	// Note that closing the *sql.DB is REQUIRED; pool tuning cannot
	// substitute. golang-migrate's postgres driver takes a dedicated
	// *sql.Conn in WithInstance and holds it until Close, so
	// SetMaxIdleConns(0) would release nothing.
	//
	// Version/Down/DownAll reopen on demand (see acquire). They are
	// operator and test paths measured in calls per deployment, so an
	// extra connect there is free; a held backend per pod is not.
	if srcErr, dbErr := m.Close(); srcErr != nil {
		return fmt.Errorf("migrate: close source after Up: %w", srcErr)
	} else if dbErr != nil {
		return fmt.Errorf("migrate: close db after Up: %w", dbErr)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("migrate: close db handle after Up: %w", err)
	}

	r.migrate = nil
	r.dbHandle = nil
	r.started = true
	return nil
}

// acquire returns a live migrate instance, opening one if Start has
// already run and released it. Callers must hold r.mu for WRITING.
//
// Start deliberately leaves nothing open (see above), so every path
// that actually needs the database reopens here rather than relying on
// a handle whose only purpose would be to exist.
func (r *Runner) acquireLocked() (*migratelib.Migrate, error) {
	if !r.started {
		return nil, ErrNotStarted
	}
	if r.migrate != nil {
		return r.migrate, nil
	}
	db, err := sql.Open("pgx", r.cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("migrate: reopen db: %w", err)
	}
	drv, err := pgxmigrate.WithInstance(db, &pgxmigrate.Config{})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: reopen postgres driver: %w", err)
	}
	src, err := iofssrc.New(r.src, r.srcPath)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: reopen iofs source: %w", err)
	}
	m, err := migratelib.NewWithInstance("iofs", src, "postgres", drv)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: reinstantiate: %w", err)
	}
	r.migrate = m
	r.dbHandle = db
	return m, nil
}

// Stop closes the underlying database/sql connection and the migrate
// instance. Idempotent.
func (r *Runner) Stop(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		return nil
	}
	var firstErr error
	if r.migrate != nil {
		// migrate.Close returns (srcErr, dbErr); we don't lose either.
		if srcErr, dbErr := r.migrate.Close(); srcErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("migrate: close source: %w", srcErr)
		} else if dbErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("migrate: close db (via migrate): %w", dbErr)
		}
		r.migrate = nil
	}
	if r.dbHandle != nil {
		if err := r.dbHandle.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("migrate: close db: %w", err)
		}
		r.dbHandle = nil
	}
	r.started = false
	return firstErr
}

// Version returns the schema version recorded in the
// schema_migrations table, plus dirty=true if the previous migration
// failed mid-way and the operator must clean up.
//
// Returns (0, false, nil) if no migrations have been applied yet.
func (r *Runner) Version() (uint, bool, error) {
	r.mu.Lock()
	m, err := r.acquireLocked()
	r.mu.Unlock()
	if err != nil {
		return 0, false, err
	}
	v, dirty, err := m.Version()
	if errors.Is(err, migratelib.ErrNilVersion) {
		return 0, false, nil
	}
	return v, dirty, err
}

// Down rolls the schema back by N steps. Used for tests and
// operator-initiated rollbacks. Never invoked automatically.
//
// Passing 0 or negative is a no-op (returns nil).
func (r *Runner) Down(n int) error {
	if n <= 0 {
		return nil
	}
	r.mu.Lock()
	m, err := r.acquireLocked()
	r.mu.Unlock()
	if err != nil {
		return err
	}
	if err := m.Steps(-n); err != nil && !errors.Is(err, migratelib.ErrNoChange) {
		return fmt.Errorf("migrate: roll back %d step(s): %w", n, err)
	}
	return nil
}

// DownAll rolls every migration back. Tests and last-resort operator
// use only.
func (r *Runner) DownAll() error {
	r.mu.Lock()
	m, err := r.acquireLocked()
	r.mu.Unlock()
	if err != nil {
		return err
	}
	if err := m.Down(); err != nil && !errors.Is(err, migratelib.ErrNoChange) {
		return fmt.Errorf("migrate: roll back all: %w", err)
	}
	return nil
}
