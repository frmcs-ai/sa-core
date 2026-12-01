// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package udr

import (
	"fmt"
	"log/slog"

	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/db/migrate"
)

// backends is the UDR's persistence tier: one Postgres in the default
// posture, N in the sharded one, behind a single store.Storage.
//
// Unifying the two shapes here rather than branching through New keeps
// the rest of the app ignorant of sharding — the handlers take a
// Storage and never learn how many databases are behind it, which is
// the property that lets the shard count change without touching a
// single 3GPP handler.
type backends struct {
	store      store.Storage
	pools      []*db.Pool
	migrations []*migrate.Runner
	// regions[i] labels pools[i]. Empty in the unsharded posture.
	regions []string
}

// healthName is the readiness check name for shard i.
//
// The unsharded name stays "postgres" byte-for-byte: an existing
// deployment's alerts and dashboards key off it, and renaming a health
// check is a silent way to break every one of them.
func (b *backends) healthName(i int) string {
	if len(b.regions) == 0 {
		return "postgres"
	}
	return fmt.Sprintf("postgres-%s", b.regions[i])
}

// satName is the saturation-source name for shard i. Prefixed with the
// NF so a report reading "bound by udr-postgres-eu-west" says both what
// resource and which shard without a lookup.
func (b *backends) satName(i int) string {
	if len(b.regions) == 0 {
		return "udr-postgres"
	}
	return fmt.Sprintf("udr-postgres-%s", b.regions[i])
}

// buildBackends constructs the persistence tier from config.
//
// EVERY shard gets its own migrate.Runner against its own DSN. Sharing
// one would leave N-1 databases on an older schema while the UDR
// believes it migrated — the failure would surface later as a column
// that exists for some subscribers and not others, which is far harder
// to diagnose than a migration that fails at startup.
func buildBackends(cfg Config, log *slog.Logger) (*backends, error) {
	specs, err := store.ParseShardMap(cfg.ShardMap)
	if err != nil {
		return nil, fmt.Errorf("udr: %w", err)
	}

	// Unsharded: runtime and migration endpoints are both explicit.
	if len(specs) == 0 {
		pool, err := db.New(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("udr: db pool: %w", err)
		}
		mig, err := migrate.New(migrate.Config{DSN: db.MigrateDSN()}, migrationsFS, "migrations")
		if err != nil {
			return nil, fmt.Errorf("udr: migrate: %w", err)
		}
		return &backends{
			store:      store.NewPostgres(pool),
			pools:      []*db.Pool{pool},
			migrations: []*migrate.Runner{mig},
		}, nil
	}

	b := &backends{}
	shards := make([]store.Shard, 0, len(specs))
	for _, sp := range specs {
		shardCfg := cfg.DB
		shardCfg.DSN = sp.DSN
		pool, err := db.New(shardCfg)
		if err != nil {
			return nil, fmt.Errorf("udr: shard %s db pool: %w", sp.Region, err)
		}
		// Migrations go to the shard's required DIRECT DSN; see
		// ShardSpec.MigrateDSN for why they must not share a
		// transaction-mode pooler with the runtime path.
		mig, err := migrate.New(migrate.Config{DSN: sp.MigrateDSN}, migrationsFS, "migrations")
		if err != nil {
			return nil, fmt.Errorf("udr: shard %s migrate: %w", sp.Region, err)
		}
		b.pools = append(b.pools, pool)
		b.migrations = append(b.migrations, mig)
		b.regions = append(b.regions, sp.Region)
		shards = append(shards, store.Shard{
			Lo: sp.Lo, Hi: sp.Hi, Region: sp.Region,
			Store: store.NewPostgres(pool),
		})
	}

	sharded, err := store.NewSharded(shards)
	if err != nil {
		return nil, fmt.Errorf("udr: %w", err)
	}
	b.store = sharded

	for _, sh := range sharded.Shards() {
		log.Info("udr: subscriber shard", "region", sh.Region, "lo", sh.Lo, "hi", sh.Hi)
	}
	log.Info("udr: subscriber database sharded by SUPI range", "shards", len(shards))
	return b, nil
}
