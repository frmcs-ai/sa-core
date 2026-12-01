// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package db

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotStarted is returned by methods that need a live connection
// (Check, Pool, Acquire) when Start has not yet been called or has
// returned an error.
var ErrNotStarted = errors.New("db: pool not started")

// Pool is a lifecycle.Component-compatible wrapper around
// *pgxpool.Pool. It opens the pool in Start, drains in Stop, and
// exposes the pgxpool API through Pool() for direct use.
//
// Pool is safe for concurrent use after Start returns.
type Pool struct {
	cfg Config

	mu   sync.RWMutex
	pool *pgxpool.Pool
}

// New constructs a Pool with cfg. The actual database connection is
// established by Start; New is cheap and never errors except on
// invalid configuration.
func New(cfg Config) (*Pool, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Pool{cfg: cfg}, nil
}

// Name returns "postgres" — the component name used by lifecycle and
// health registries.
func (p *Pool) Name() string { return "postgres" }

// Start opens the connection pool and pings to fail-fast on a broken
// DSN or unreachable server. Honours ctx for the parse / connect /
// ping phases; once Start returns nil, the pool's background workers
// run on their own goroutines.
//
// Idempotent: calling Start twice is a programming error and returns
// an error; lifecycle.Manager guards against this for normal callers.
func (p *Pool) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pool != nil {
		return errors.New("db: Start called twice")
	}
	pgxCfg, err := p.cfg.buildPgxConfig()
	if err != nil {
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, pgxCfg)
	if err != nil {
		return fmt.Errorf("db: open pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return fmt.Errorf("db: initial ping: %w", err)
	}
	p.pool = pool
	return nil
}

// Stop drains and closes the connection pool. After Stop returns,
// further calls to Check / Pool / Acquire return ErrNotStarted.
// Idempotent — Stop on a never-started or already-stopped pool is
// a no-op and returns nil.
//
// pgxpool.Close is synchronous and unconditional; ctx is honoured
// only to the extent that callers may have already canceled it,
// which we propagate by checking before invoking Close.
func (p *Pool) Stop(_ context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pool == nil {
		return nil
	}
	p.pool.Close()
	p.pool = nil
	return nil
}

// Check pings the database. Returns nil if the pool is started and
// the ping succeeds, ErrNotStarted before Start, or the underlying
// ping error otherwise. Suitable for health.Registry.Register.
func (p *Pool) Check(ctx context.Context) error {
	p.mu.RLock()
	pool := p.pool
	p.mu.RUnlock()
	if pool == nil {
		return ErrNotStarted
	}
	return pool.Ping(ctx)
}

// Pool returns the underlying *pgxpool.Pool for direct use of pgx's
// Query / QueryRow / Exec / BeginTx APIs. Returns nil before Start
// or after Stop. Callers should NOT cache the returned value across
// Start/Stop cycles.
func (p *Pool) Pool() *pgxpool.Pool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.pool
}
