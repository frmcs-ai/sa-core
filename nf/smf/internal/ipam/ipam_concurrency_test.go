// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Concurrency + carve-out correctness for the UE-IP allocator — the
// linchpin of the stateless SMF: fungible replicas allocate against ONE
// durable Postgres ledger, so the DB constraints (not app logic) must
// guarantee no two UEs ever share an address, and each UPF's carve-out
// must be disjoint. These tests hammer the allocator concurrently and
// assert exactly that. Needs Docker (testcontainers); skips otherwise.

package ipam_test

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/ipam"
	"github.com/makemytechnology/mmt-studio-core/platform/db/migrate"
)

func startPostgres(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	c, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_ipam_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres: %v", err)
	}
	dsn, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(c)
		t.Fatalf("dsn: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(c) }
}

func newPool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	dsn, stop := startPostgres(t, ctx)
	t.Cleanup(stop)

	// Run the same versioned SQL and migration component used by the SMF.
	// A hand-written effective schema drifted when 000004 added IP leases,
	// causing every Allocate test to exercise an impossible product shape.
	runner, err := migrate.New(migrate.Config{DSN: dsn}, os.DirFS("../.."), "migrations")
	if err != nil {
		t.Fatalf("migration runner: %v", err)
	}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("apply SMF migrations: %v", err)
	}
	if err := runner.Stop(ctx); err != nil {
		t.Fatalf("stop migration runner: %v", err)
	}

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestSchema_IPLeaseMigrationShape(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t, ctx)

	var columnType string
	var notNull bool
	if err := pool.QueryRow(ctx, `
SELECT format_type(atttypid, atttypmod), attnotnull
  FROM pg_attribute
 WHERE attrelid = 'smf_ue_ip'::regclass
   AND attname = 'lease_expires_at'
   AND NOT attisdropped`).Scan(&columnType, &notNull); err != nil {
		t.Fatalf("lease_expires_at shape: %v", err)
	}
	if columnType != "timestamp with time zone" || notNull {
		t.Fatalf("lease_expires_at shape=(%q, notNull=%t), want nullable timestamp with time zone", columnType, notNull)
	}

	var indexDef string
	if err := pool.QueryRow(ctx, `SELECT pg_get_indexdef('smf_ue_ip_lease'::regclass)`).Scan(&indexDef); err != nil {
		t.Fatalf("smf_ue_ip_lease shape: %v", err)
	}
	const wantIndex = "CREATE INDEX smf_ue_ip_lease ON public.smf_ue_ip USING btree (lease_expires_at)"
	if indexDef != wantIndex {
		t.Fatalf("smf_ue_ip_lease=%q, want %q", indexDef, wantIndex)
	}
}

// Concurrent allocation for DISTINCT sessions must yield DISTINCT
// addresses — no two UEs ever share an IP, even with every request
// racing (the multi-replica SMF failure mode).
func TestAllocate_ConcurrentDistinctSessions_NoDuplicateIPs(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t, ctx)
	poolFn := func() *pgxpool.Pool { return pool }

	a, err := ipam.New(poolFn, "10.45.0.0/17")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pfx := netip.MustParsePrefix("10.45.0.0/17")
	gw := netip.MustParseAddr("10.45.0.1")

	const N = 200
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := make(map[netip.Addr]string, N)
	errs := make(chan error, N)

	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			supi := fmt.Sprintf("imsi-%05d", i)
			addr, err := a.Allocate(ctx, "internet", "upf-a", supi, 1)
			if err != nil {
				errs <- fmt.Errorf("%s: %w", supi, err)
				return
			}
			if !pfx.Contains(addr) || addr == gw || addr.Compare(gw) <= 0 {
				errs <- fmt.Errorf("%s: addr %v out of pool / hit gateway/network", supi, addr)
				return
			}
			mu.Lock()
			if prev, dup := seen[addr]; dup {
				mu.Unlock()
				errs <- fmt.Errorf("DUPLICATE IP %v: %s and %s", addr, prev, supi)
				return
			}
			seen[addr] = supi
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if len(seen) != N {
		t.Fatalf("expected %d distinct addresses, got %d", N, len(seen))
	}
}

// A concurrent DUPLICATE of the SAME session (a retried CreateSMContext
// fanned to multiple replicas) must be IDEMPOTENT: every caller gets the
// one address the session holds, and none errors. Exercises the 23505
// session-unique branch.
func TestAllocate_ConcurrentDuplicateSession_Idempotent(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t, ctx)
	poolFn := func() *pgxpool.Pool { return pool }

	a, err := ipam.New(poolFn, "10.45.0.0/17")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const M = 64
	var wg sync.WaitGroup
	got := make([]netip.Addr, M)
	errs := make(chan error, M)
	for i := 0; i < M; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			addr, err := a.Allocate(ctx, "internet", "upf-a", "imsi-dup", 1)
			if err != nil {
				errs <- err
				return
			}
			got[i] = addr
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("duplicate-session allocate errored (should be idempotent): %v", e)
	}
	for i := 1; i < M; i++ {
		if got[i] != got[0] {
			t.Fatalf("idempotency broken: caller 0 got %v, caller %d got %v", got[0], i, got[i])
		}
	}
}

// Two UPFs with disjoint carve-outs must produce disjoint address ranges
// — the property that makes active-active fleet allocation safe. upf-a
// over 10.45.0.0/17, upf-b over 10.45.128.0/17, ONE shared ledger.
func TestAllocate_DisjointCarveOutsAcrossUPFs(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t, ctx)
	poolFn := func() *pgxpool.Pool { return pool }

	aA, err := ipam.New(poolFn, "10.45.0.0/17")
	if err != nil {
		t.Fatalf("New A: %v", err)
	}
	aB, err := ipam.New(poolFn, "10.45.128.0/17")
	if err != nil {
		t.Fatalf("New B: %v", err)
	}
	pfxA := netip.MustParsePrefix("10.45.0.0/17")
	pfxB := netip.MustParsePrefix("10.45.128.0/17")

	all := make(map[netip.Addr]string)
	const K = 50
	for i := 0; i < K; i++ {
		addrA, err := aA.Allocate(ctx, "internet", "upf-a", fmt.Sprintf("a-%03d", i), 1)
		if err != nil {
			t.Fatalf("A alloc: %v", err)
		}
		if !pfxA.Contains(addrA) || pfxB.Contains(addrA) {
			t.Errorf("upf-a addr %v not confined to its /17", addrA)
		}
		if prev, dup := all[addrA]; dup {
			t.Fatalf("cross-UPF DUPLICATE %v: %s and a-%03d", addrA, prev, i)
		}
		all[addrA] = fmt.Sprintf("a-%03d", i)

		addrB, err := aB.Allocate(ctx, "internet", "upf-b", fmt.Sprintf("b-%03d", i), 1)
		if err != nil {
			t.Fatalf("B alloc: %v", err)
		}
		if !pfxB.Contains(addrB) || pfxA.Contains(addrB) {
			t.Errorf("upf-b addr %v not confined to its /17", addrB)
		}
		if prev, dup := all[addrB]; dup {
			t.Fatalf("cross-UPF DUPLICATE %v: %s and b-%03d", addrB, prev, i)
		}
		all[addrB] = fmt.Sprintf("b-%03d", i)
	}
	if len(all) != 2*K {
		t.Fatalf("expected %d distinct addresses across both UPFs, got %d", 2*K, len(all))
	}
}
