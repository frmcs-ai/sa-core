// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/makemytechnology/mmt-studio-core/platform/db"
)

// startPostgres spins up a throwaway Postgres container and returns its
// DSN plus a teardown closure. Skips the test if Docker is unavailable
// or the container fails to start within the timeout.
func startPostgres(t *testing.T, ctx context.Context) (dsn string, teardown func()) {
	t.Helper()
	container, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres container (is Docker running?): %v", err)
	}
	dsn, err = container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("get DSN: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(container) }
}

func defaultConfig(dsn string) db.Config {
	return db.Config{
		DSN:               dsn,
		MaxConns:          4,
		MinConns:          1,
		ConnectTimeout:    5 * time.Second,
		HealthCheckPeriod: 5 * time.Second,
	}
}

func TestPool_StartCheckQueryStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	dsn, down := startPostgres(t, ctx)
	defer down()

	p, err := db.New(defaultConfig(dsn))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := p.Check(ctx); err != nil {
		t.Errorf("Check after Start: %v", err)
	}

	var got int
	row := p.Pool().QueryRow(ctx, "SELECT $1::int + $2::int", 6, 7)
	if err := row.Scan(&got); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if got != 13 {
		t.Errorf("query result=%d, want 13", got)
	}

	if err := p.Stop(ctx); err != nil {
		t.Errorf("Stop: %v", err)
	}
	if err := p.Check(ctx); !errors.Is(err, db.ErrNotStarted) {
		t.Errorf("Check after Stop=%v, want ErrNotStarted", err)
	}
	if p.Pool() != nil {
		t.Error("Pool() after Stop should be nil")
	}
}

func TestPool_StopIsIdempotent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	dsn, down := startPostgres(t, ctx)
	defer down()

	p, _ := db.New(defaultConfig(dsn))
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := p.Stop(ctx); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if err := p.Stop(ctx); err != nil {
		t.Errorf("second Stop should be no-op, got %v", err)
	}
}

func TestPool_CheckBeforeStartIsErrNotStarted(t *testing.T) {
	p, err := db.New(defaultConfig("postgres://x:y@localhost:5432/z?sslmode=disable"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = p.Check(context.Background())
	if !errors.Is(err, db.ErrNotStarted) {
		t.Errorf("Check before Start=%v, want ErrNotStarted", err)
	}
}

func TestPool_StartTwiceErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	p, _ := db.New(defaultConfig(dsn))
	if err := p.Start(ctx); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	defer func() { _ = p.Stop(ctx) }()

	if err := p.Start(ctx); err == nil {
		t.Error("second Start should error")
	}
}

func TestPool_StartFailsOnBadDSN(t *testing.T) {
	p, err := db.New(defaultConfig("postgres://nope:nope@127.0.0.1:1/none?sslmode=disable&connect_timeout=2"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.Start(ctx); err == nil {
		t.Error("Start should error on unreachable DB")
	}
	if p.Pool() != nil {
		t.Error("Pool() should be nil after failed Start")
	}
}
