// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package db

import (
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const testDSN = "postgres://u:p@h:5432/d?sslmode=disable"

func baseCfg() Config {
	return Config{
		DSN:            testDSN,
		MaxConns:       10,
		MinConns:       0,
		ConnectTimeout: 5 * time.Second,
	}
}

// The default must stay pgx's own. Silently switching every deployment
// — including the direct ones — to a pooler-safe mode is not something
// an ABSENT env var should do.
func TestDefaultQueryExecModeIsPgxDefault(t *testing.T) {
	if DefaultQueryExecMode != ExecModeCacheStatement {
		t.Fatalf("DefaultQueryExecMode = %q, want %q",
			DefaultQueryExecMode, ExecModeCacheStatement)
	}
	cfg := baseCfg()
	pcfg, err := cfg.buildPgxConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := pcfg.ConnConfig.DefaultQueryExecMode; got != pgx.QueryExecModeCacheStatement {
		t.Fatalf("empty QueryExecMode produced %v, want CacheStatement", got)
	}
}

// The pooled mode must NOT be the one that uses named server-side
// prepared statements — that is the whole failure this constant exists
// to avoid.
func TestPooledModeDoesNotUseNamedPreparedStatements(t *testing.T) {
	if PooledQueryExecMode == ExecModeCacheStatement {
		t.Fatal("PooledQueryExecMode is cache_statement — under transaction " +
			"pooling this fails with 'prepared statement does not exist', " +
			"and only under load")
	}
	m, err := parseQueryExecMode(PooledQueryExecMode)
	if err != nil {
		t.Fatal(err)
	}
	if m == pgx.QueryExecModeCacheStatement {
		t.Fatalf("PooledQueryExecMode %q maps to CacheStatement", PooledQueryExecMode)
	}
}

func TestEveryModeNameMapsAndReachesPgx(t *testing.T) {
	want := map[string]pgx.QueryExecMode{
		ExecModeCacheStatement: pgx.QueryExecModeCacheStatement,
		ExecModeCacheDescribe:  pgx.QueryExecModeCacheDescribe,
		ExecModeDescribeExec:   pgx.QueryExecModeDescribeExec,
		ExecModeExec:           pgx.QueryExecModeExec,
		ExecModeSimpleProtocol: pgx.QueryExecModeSimpleProtocol,
	}
	for name, mode := range want {
		got, err := parseQueryExecMode(name)
		if err != nil {
			t.Fatalf("parse %q: %v", name, err)
		}
		if got != mode {
			t.Fatalf("parse %q = %v, want %v", name, got, mode)
		}
		// And it must actually land on the pgx config, not just parse.
		cfg := baseCfg()
		cfg.QueryExecMode = name
		pcfg, err := cfg.buildPgxConfig()
		if err != nil {
			t.Fatalf("build %q: %v", name, err)
		}
		if pcfg.ConnConfig.DefaultQueryExecMode != mode {
			t.Fatalf("%q reached pgx as %v", name, pcfg.ConnConfig.DefaultQueryExecMode)
		}
	}
	// Case and surrounding space are operator typing, not intent.
	if _, err := parseQueryExecMode("  Cache_Describe "); err != nil {
		t.Fatalf("mixed case rejected: %v", err)
	}
}

// A typo must fail at startup, LOUDLY. Falling back to the default
// would give the pooled overlay cache_statement and a failure that
// appears only once the pooler starts reusing backends — in
// production, under load, with nothing pointing at the typo.
func TestUnknownModeIsAStartupError(t *testing.T) {
	t.Setenv(QueryExecModeEnv, "cache_describ") // one character short
	if _, err := queryExecModeFromEnv(); err == nil {
		t.Fatal("a typo in PG_QUERY_EXEC_MODE was silently accepted")
	}
	cfg := baseCfg()
	cfg.QueryExecMode = "nonsense"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted an unknown QueryExecMode")
	}
	if _, err := cfg.buildPgxConfig(); err == nil {
		t.Fatal("buildPgxConfig accepted an unknown QueryExecMode")
	}
}

func TestQueryExecModeFromEnv(t *testing.T) {
	t.Setenv(QueryExecModeEnv, "")
	if got, err := queryExecModeFromEnv(); err != nil || got != DefaultQueryExecMode {
		t.Fatalf("empty env = %q, %v; want the default", got, err)
	}
	t.Setenv(QueryExecModeEnv, "  DESCRIBE_EXEC  ")
	got, err := queryExecModeFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if got != ExecModeDescribeExec {
		t.Fatalf("= %q, want %q", got, ExecModeDescribeExec)
	}
}

func TestMigrateDSNRequiresExplicitValue(t *testing.T) {
	assertPanics := func(t *testing.T) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatal("MigrateDSN did not panic")
			}
		}()
		_ = MigrateDSN()
	}

	t.Run("unset", func(t *testing.T) {
		old, hadOld := os.LookupEnv(MigrateDSNEnv)
		if err := os.Unsetenv(MigrateDSNEnv); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if hadOld {
				_ = os.Setenv(MigrateDSNEnv, old)
			} else {
				_ = os.Unsetenv(MigrateDSNEnv)
			}
		})
		assertPanics(t)
	})

	cases := []struct {
		name  string
		value string
	}{
		{name: "empty", value: ""},
		{name: "whitespace", value: "   "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(MigrateDSNEnv, tc.value)
			assertPanics(t)
		})
	}
}

func TestMigrateDSNOverridesWhenSet(t *testing.T) {
	const direct = "postgres://u:p@direct:5432/d?sslmode=disable"
	t.Setenv(MigrateDSNEnv, "  "+direct+"  ")
	if got := MigrateDSN(); got != direct {
		t.Fatalf("MigrateDSN = %q, want %q", got, direct)
	}
}

// The pooled posture is three coordinated settings. This asserts the
// pair that lives in Go stays coherent, so a future edit that changes
// one has to look at the other.
func TestPooledPostureIsCoherent(t *testing.T) {
	t.Setenv(QueryExecModeEnv, PooledQueryExecMode)
	mode, err := queryExecModeFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseCfg()
	cfg.QueryExecMode = mode
	cfg.MinConns = 0 // a pod must not hold a warm pool in front of the pooler
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the documented pooled config does not validate: %v", err)
	}
	pcfg, err := cfg.buildPgxConfig()
	if err != nil {
		t.Fatal(err)
	}
	if pcfg.ConnConfig.DefaultQueryExecMode == pgx.QueryExecModeCacheStatement {
		t.Fatal("pooled config still uses named prepared statements")
	}
	if pcfg.MinConns != 0 {
		t.Fatalf("pooled config keeps %d warm connections per pod", pcfg.MinConns)
	}
}

// An unstarted or stopped pool must report "unknown", not a
// fabricated zero-of-zero that would read as a healthy idle pool.
func TestSaturationSourceOnAnUnstartedPool(t *testing.T) {
	p, err := New(baseCfg())
	if err != nil {
		t.Fatal(err)
	}
	src := NewSaturationSource("test-postgres", p)
	if src.Name() != "test-postgres" {
		t.Fatalf("Name = %q", src.Name())
	}
	s := src.Sample()
	if s.Bounded() {
		t.Fatalf("unstarted pool claimed a capacity of %v", s.Capacity)
	}
	if s.Utilization() != 0 {
		t.Fatalf("unstarted pool reported utilisation %v", s.Utilization())
	}
	// Nil receiver / nil pool must not panic on an observability path.
	var nilSrc *SaturationSource
	_ = nilSrc.Sample()
	_ = NewSaturationSource("x", nil).Sample()
}
