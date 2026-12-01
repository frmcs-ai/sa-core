// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package db

import (
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config configures a pgx connection pool. DSN is required; everything
// else has a default appropriate for a Phase-1 NF (low traffic, small
// pool). Operators tune via env at deploy time.
type Config struct {
	// DSN is a libpq-style Postgres URL or key=value string. Required.
	// Examples:
	//   postgres://user:pass@host:5432/dbname?sslmode=require
	//   host=host port=5432 user=user password=pass dbname=db sslmode=require
	DSN string

	// MaxConns is the upper bound on simultaneous connections.
	MaxConns int32

	// MinConns is the number of idle connections to keep warm.
	MinConns int32

	// ConnectTimeout caps a single connection attempt's duration.
	ConnectTimeout time.Duration

	// HealthCheckPeriod is the interval at which pgxpool runs its
	// internal background health check (separate from /readyz).
	HealthCheckPeriod time.Duration

	// QueryExecMode selects how pgx executes statements. Empty means
	// DefaultQueryExecMode. See execmode.go — behind a transaction-mode
	// pooler this MUST NOT be cache_statement.
	QueryExecMode string
}

// ConfigFromEnv reads platform/db config from environment variables.
//
//	PG_DSN                 required — Postgres connection string
//	PG_MAX_CONNS           default 10
//	PG_MIN_CONNS           default 2
//	PG_CONNECT_TIMEOUT     default 5s
//	PG_HEALTHCHECK_PERIOD  default 30s
//	PG_QUERY_EXEC_MODE     default cache_statement (see execmode.go)
//
// PG_MIN_CONNS deserves a note at 500M: it is connections each pod
// HOLDS OPEN whether or not it is doing anything. Two per pod across a
// ~1,280-pod regional SMF fleet is ~2,560 permanently occupied Postgres
// backends at zero traffic — a bigger standing cost than PG_MAX_CONNS,
// which is at least only reached under load. Behind a pooler the right
// value is 0: the pooler is the warm pool, and keeping a second one
// per pod defeats the point of putting it there.
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.DSN = config.MustString("PG_DSN")

	mx, err := config.Int32("PG_MAX_CONNS", 0)
	if err != nil {
		return cfg, err
	}
	cfg.MaxConns = mx

	mn, err := config.Int32("PG_MIN_CONNS", 0)
	if err != nil {
		return cfg, err
	}
	cfg.MinConns = mn

	ct, err := config.Duration("PG_CONNECT_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.ConnectTimeout = ct

	hp, err := config.Duration("PG_HEALTHCHECK_PERIOD", 0)
	if err != nil {
		return cfg, err
	}
	cfg.HealthCheckPeriod = hp

	qm, err := queryExecModeFromEnv()
	if err != nil {
		return cfg, err
	}
	cfg.QueryExecMode = qm

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate checks that field values are internally consistent.
func (c Config) Validate() error {
	if c.DSN == "" {
		return fmt.Errorf("db: DSN is required")
	}
	if c.MaxConns <= 0 {
		return fmt.Errorf("db: MaxConns must be > 0, got %d", c.MaxConns)
	}
	if c.MinConns < 0 {
		return fmt.Errorf("db: MinConns must be >= 0, got %d", c.MinConns)
	}
	if c.MinConns > c.MaxConns {
		return fmt.Errorf("db: MinConns (%d) > MaxConns (%d)", c.MinConns, c.MaxConns)
	}
	if c.ConnectTimeout <= 0 {
		return fmt.Errorf("db: ConnectTimeout must be > 0, got %v", c.ConnectTimeout)
	}
	if c.QueryExecMode != "" {
		if _, err := parseQueryExecMode(c.QueryExecMode); err != nil {
			return err
		}
	}
	return nil
}

// buildPgxConfig produces a *pgxpool.Config from cfg, parsing the DSN
// and applying the pool / connection tunables.
func (c Config) buildPgxConfig() (*pgxpool.Config, error) {
	pcfg, err := pgxpool.ParseConfig(c.DSN)
	if err != nil {
		return nil, fmt.Errorf("db: parse DSN: %w", err)
	}
	pcfg.MaxConns = c.MaxConns
	pcfg.MinConns = c.MinConns
	pcfg.ConnConfig.ConnectTimeout = c.ConnectTimeout
	if c.HealthCheckPeriod > 0 {
		pcfg.HealthCheckPeriod = c.HealthCheckPeriod
	}
	mode := c.QueryExecMode
	if mode == "" {
		mode = DefaultQueryExecMode
	}
	qm, err := parseQueryExecMode(mode)
	if err != nil {
		return nil, err
	}
	pcfg.ConnConfig.DefaultQueryExecMode = qm
	return pcfg, nil
}
