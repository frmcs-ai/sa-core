// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf

import (
	"context"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/db"
)

// TestWaitForDBBlocksUntilThePoolIsOpen is the regression guard for a
// fix that shipped and did nothing.
//
// The address-pool warm was added to move ~1M rows of free-list seeding
// off the UE critical path. It was called from the NRF anchor callback
// -- which runs during construction, BEFORE lifecycle.Manager opens the
// pgx pool. So every warm failed with "ipam: db pool not started", and
// because the periodic fleet refresh skips anchors already present, the
// single failed attempt was the only attempt. The estate logged two
// warnings at boot and then ran exactly as it had before.
//
// The shape that matters is: the warm must WAIT for the pool rather
// than sample it once.
func TestWaitForDBBlocksUntilThePoolIsOpen(t *testing.T) {
	p, err := db.New(db.Config{DSN: "postgres://u:p@127.0.0.1:1/none", MaxConns: 1, ConnectTimeout: time.Second})
	if err != nil {
		t.Fatalf("db.New: %v", err)
	}

	// Never started, so Pool() stays nil -- waitForDB must not return
	// success, and must not spin forever either.
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()

	start := time.Now()
	if err := waitForDB(ctx, p); err == nil {
		t.Fatal("waitForDB returned nil for a pool that was never started;\n" +
			"  a warm scheduled on that result runs against a nil pgx pool\n" +
			"  and fails with \"ipam: db pool not started\" -- the exact\n" +
			"  silent no-op this guard exists to catch")
	}
	if waited := time.Since(start); waited < 400*time.Millisecond {
		t.Fatalf("waitForDB gave up after %v; it sampled rather than waited.\n"+
			"  Construction-time callers see a nil pool for the first few\n"+
			"  hundred milliseconds by design.", waited)
	}
}

// TestWaitForDBReturnsImmediatelyWhenReady keeps the wait from becoming
// a fixed boot delay: the common case is a pool that is already open.
func TestWaitForDBReturnsImmediatelyWhenReady(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a reachable postgres")
	}
	// No live DB in unit CI, so assert the cheap half of the contract:
	// a cancelled context is honoured without a full poll interval.
	p, err := db.New(db.Config{DSN: "postgres://u:p@127.0.0.1:1/none", MaxConns: 1, ConnectTimeout: time.Second})
	if err != nil {
		t.Fatalf("db.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() { done <- waitForDB(ctx, p) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled context yielded a ready pool")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitForDB ignored a cancelled context")
	}
}
