// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package db

import (
	"fmt"
	"os"
	"strings"
)

// MigrateDSNEnv names a SEPARATE Postgres DSN for schema migrations.
//
// # WHY MIGRATIONS CANNOT SHARE THE POOLED DSN
//
// Collapsing the estate's Postgres fan-out means a transaction-mode
// pooler, and transaction mode hands the backend back at every COMMIT.
// golang-migrate's Postgres driver — the one platform/db/migrate wraps
// — guards a migration run with pg_advisory_lock, which is SESSION
// scoped: it is taken outside any transaction and held across the whole
// run.
//
// Under transaction pooling those two facts do not compose. The lock is
// acquired on whichever backend served that statement; the next
// statement very likely lands on a different backend that does not hold
// it, so the mutual exclusion the lock exists to provide is simply
// absent — two pods can migrate the same database concurrently — and
// the lock itself is orphaned on a backend that has been handed to
// somebody else. Nothing errors. That is what makes it worth a
// dedicated env var rather than a comment.
//
// So migrations go DIRECT to Postgres (or through a session-mode pool)
// while the NF's runtime traffic goes through the transaction pool.
// Two DSNs, because they are two different requirements.
//
// The value is required even in an unpooled deployment. Repeating the direct
// DSN is intentional: silently reusing a different credential or endpoint is
// an unsafe fallback, and an operator must be able to audit the migration path
// independently from the runtime path.
const MigrateDSNEnv = "PG_MIGRATE_DSN"

// MigrateDSN returns the explicitly configured migration DSN. It panics during
// startup when the variable is absent or blank, matching ConfigFromEnv's
// fail-closed treatment of PG_DSN.
func MigrateDSN() string {
	v, ok := os.LookupEnv(MigrateDSNEnv)
	v = strings.TrimSpace(v)
	if !ok || v == "" {
		panic(fmt.Errorf("db: required env %s is unset or empty", MigrateDSNEnv))
	}
	return v
}
