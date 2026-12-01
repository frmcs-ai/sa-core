// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package db

import (
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
)

// # WHY A QUERY EXEC MODE IS CONFIGURABLE AT ALL
//
// Postgres is process-per-connection, so the estate's Postgres ceiling
// is a backend count, not a query rate. PG_MAX_CONNS defaults to 10 per
// pod and every NF pod opens its own pool: at a regional SMF fleet of
// ~1,280 pods that is ~12,800 backends against one cluster from the SMF
// alone. A few hundred backends is a normal Postgres ceiling and a few
// thousand is a tuned one, so the fan-out has to be collapsed by a
// pooler (PgBouncer) in TRANSACTION mode — the only mode that actually
// multiplexes, because it hands a backend back at COMMIT rather than at
// disconnect.
//
// That mode is where pgx's default stops working. pgx v5 defaults to
// QueryExecModeCacheStatement: it PREPARES each statement server-side
// under a generated name and caches the name client-side. Under
// transaction pooling the next transaction is very likely on a
// different backend, which has never seen that name — so the driver
// fails with "prepared statement ... does not exist", or, worse, hits
// a backend that HAS the name from another pod's cache and fails with
// "prepared statement ... already exists". Both appear only under load,
// because only under load does the pooler start reusing backends
// across clients.
//
// The mode therefore has to travel with the deployment topology: direct
// Postgres wants the fast cached-statement path, a pooled deployment
// must not use it. Making it an env var keeps that one decision in one
// place instead of turning into a mystery under the next rung.

// QueryExecModeEnv is the environment variable that selects the pgx
// query execution mode.
const QueryExecModeEnv = "PG_QUERY_EXEC_MODE"

// Query execution mode names accepted in PG_QUERY_EXEC_MODE. They map
// onto pgx's modes; the names are pgx's own, snake_cased.
const (
	// ExecModeCacheStatement is pgx's default and the fastest: named
	// server-side prepared statements, cached per connection. Correct
	// ONLY against Postgres directly or through a session-mode pooler.
	ExecModeCacheStatement = "cache_statement"

	// ExecModeCacheDescribe is the right choice behind a
	// transaction-mode pooler. It uses the extended protocol with
	// UNNAMED statements and caches only the type description
	// client-side, so nothing per-connection is assumed to survive.
	//
	// Its one assumption is that a statement's result types do not
	// change underneath a running process — true here, because schema
	// changes go through platform/db/migrate at rollout, not at
	// runtime.
	ExecModeCacheDescribe = "cache_describe"

	// ExecModeDescribeExec describes on EVERY execution. Always
	// correct, one extra round trip per query. The escape hatch for a
	// deployment that does change schema under a live process.
	ExecModeDescribeExec = "describe_exec"

	// ExecModeExec skips the describe and sends parameters as text.
	// Cheaper than describe_exec, but the server infers parameter
	// types, so it is the mode most likely to surprise on
	// less-common column types.
	ExecModeExec = "exec"

	// ExecModeSimpleProtocol uses the simple query protocol: no
	// parameter binding at all, values are interpolated by pgx. Last
	// resort for a pooler that cannot do the extended protocol.
	ExecModeSimpleProtocol = "simple_protocol"
)

// DefaultQueryExecMode is what applies when PG_QUERY_EXEC_MODE is
// unset.
//
// It is deliberately pgx's own default rather than the pooler-safe one:
// silently changing how every NF talks to Postgres, on every deployment
// including the direct ones, is not something an absent env var should
// do. The pooled overlays set it explicitly, which is also what makes
// the topology readable from the manifest.
const DefaultQueryExecMode = ExecModeCacheStatement

// PooledQueryExecMode is the mode a transaction-pooled deployment must
// use. Named so the manifests and this file cannot drift.
const PooledQueryExecMode = ExecModeCacheDescribe

// parseQueryExecMode maps a mode name to pgx's constant.
func parseQueryExecMode(s string) (pgx.QueryExecMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ExecModeCacheStatement:
		return pgx.QueryExecModeCacheStatement, nil
	case ExecModeCacheDescribe:
		return pgx.QueryExecModeCacheDescribe, nil
	case ExecModeDescribeExec:
		return pgx.QueryExecModeDescribeExec, nil
	case ExecModeExec:
		return pgx.QueryExecModeExec, nil
	case ExecModeSimpleProtocol:
		return pgx.QueryExecModeSimpleProtocol, nil
	default:
		return 0, fmt.Errorf(
			"db: %s=%q is not a known mode (want one of %s, %s, %s, %s, %s)",
			QueryExecModeEnv, s,
			ExecModeCacheStatement, ExecModeCacheDescribe,
			ExecModeDescribeExec, ExecModeExec, ExecModeSimpleProtocol)
	}
}

// queryExecModeFromEnv reads PG_QUERY_EXEC_MODE. An unrecognised value
// is an error rather than a fallback: falling back to the default here
// would mean a typo in the pooled overlay produces cache_statement, and
// the resulting "prepared statement does not exist" storm appears only
// once the pooler starts reusing backends — i.e. under load, in
// production, with nothing pointing at the typo.
func queryExecModeFromEnv() (string, error) {
	v, ok := os.LookupEnv(QueryExecModeEnv)
	if !ok || strings.TrimSpace(v) == "" {
		return DefaultQueryExecMode, nil
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if _, err := parseQueryExecMode(v); err != nil {
		return "", err
	}
	return v, nil
}
