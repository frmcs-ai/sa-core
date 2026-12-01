// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"fmt"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the Valkey connection parameters.
type Config struct {
	// Endpoint is the Valkey host:port. Required.
	Endpoint string

	// Username is the ACL username if Valkey ACL is enabled. Optional.
	Username string

	// Password authenticates against Valkey. Optional.
	Password string

	// DB selects the logical database (0–15 by default). Default 0.
	DB int

	// DialTimeout caps a connection attempt.
	DialTimeout time.Duration

	// ReadTimeout caps a single command's read half.
	ReadTimeout time.Duration

	// WriteTimeout caps a single command's write half.
	WriteTimeout time.Duration

	// MinReplicas, if > 0, makes every Put issue a WAIT N TIMEOUT
	// after the SET so the write blocks until at least N replicas
	// have acknowledged. The TS 29.598 contract is silent on
	// replica consistency, but the implementation plan calls this
	// out as a knob for "critical security-context writes."
	MinReplicas int

	// Endpoints is the CLUSTER seed list. When it holds more than one
	// address the store speaks Valkey Cluster and the addresses are
	// seeds for slot discovery, not a static list — the client learns
	// the real topology from CLUSTER SLOTS and follows resharding.
	//
	// WHY THIS EXISTS. Sentinel (the Endpoint form) gives AVAILABILITY,
	// not capacity: every write from every NF lands on one primary with
	// a single-threaded command loop. The binding limit is memory, and
	// it is close — the 600/s rung held 10,000 calls in 82.40 MB, i.e.
	// ~8.6 KB per call, so a 3 GB primary tops out near 350K calls and
	// the 1M rung needs ~8.6 GB. maxmemory-policy is noeviction (the
	// right choice for UE context), which makes that a CLIFF: past it
	// Valkey refuses writes rather than degrading. See
	// docs/STATE-TIER-SCALING.md.
	//
	// Empty ⇒ single-node/Sentinel via Endpoint, byte-identical to the
	// pre-cluster behaviour.
	Endpoints []string

	// HashTagRecords wraps the record ID in Valkey hash-tag braces so
	// only that component decides the slot.
	//
	// The point is UE LOCALITY: with the record ID being the SUPI for
	// UE context, every record for one UE — AMF context, SM context,
	// policy — hashes to the SAME slot, so a UE's state lives on one
	// shard. Without it those records scatter, which still balances but
	// makes any future multi-record operation on one UE a cross-slot
	// error rather than a slow query.
	//
	// A tag changes only how the key HASHES; single-node Valkey ignores
	// braces entirely. It does NOT change the key's identity though —
	// keys written with and without tags are different keys, so
	// flipping this on a live store orphans existing records. UE
	// context is rebuilt by re-registration, so the operational cost is
	// a re-attach, not data loss — but it is a flag day and must be
	// planned as one. Default off; the cluster overlay turns it on.
	HashTagRecords bool
	// ReplicaWaitTimeout caps how long WAIT will block, in ms. 0
	// means "block indefinitely" — never use that in production.
	ReplicaWaitTimeout time.Duration
}

// ConfigFromEnv reads the Valkey config from environment variables.
//
//	VALKEY_ENDPOINT             required — host:port (single/Sentinel)
//	VALKEY_ENDPOINTS            optional — comma-separated CLUSTER seeds
//	VALKEY_HASH_TAG_RECORDS     default false — tag the slot by record ID
//	VALKEY_USERNAME             default ""
//	VALKEY_PASSWORD             default ""
//	VALKEY_DB                   default 0
//	VALKEY_DIAL_TIMEOUT         default 3s
//	VALKEY_READ_TIMEOUT         default 3s
//	VALKEY_WRITE_TIMEOUT        default 3s
//	VALKEY_MIN_REPLICAS         default 0 (no WAIT)
//	VALKEY_REPLICA_WAIT_TIMEOUT default 200ms
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.Endpoint = config.MustString("VALKEY_ENDPOINT")
	// VALKEY_ENDPOINTS (plural) is the cluster seed list, comma
	// separated. Set it and the store speaks Valkey Cluster.
	if s := strings.TrimSpace(config.String("VALKEY_ENDPOINTS", "")); s != "" {
		for _, a := range strings.Split(s, ",") {
			if a = strings.TrimSpace(a); a != "" {
				cfg.Endpoints = append(cfg.Endpoints, a)
			}
		}
	}
	ht, err := config.Bool("VALKEY_HASH_TAG_RECORDS", false)
	if err != nil {
		return cfg, err
	}
	cfg.HashTagRecords = ht
	cfg.Username = config.String("VALKEY_USERNAME", "")
	cfg.Password = config.String("VALKEY_PASSWORD", "")

	db, err := config.Int("VALKEY_DB", 0)
	if err != nil {
		return cfg, err
	}
	cfg.DB = db

	dt, err := config.Duration("VALKEY_DIAL_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.DialTimeout = dt

	rt, err := config.Duration("VALKEY_READ_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.ReadTimeout = rt

	wt, err := config.Duration("VALKEY_WRITE_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.WriteTimeout = wt

	mr, err := config.Int("VALKEY_MIN_REPLICAS", 0)
	if err != nil {
		return cfg, err
	}
	cfg.MinReplicas = mr

	rwt, err := config.Duration("VALKEY_REPLICA_WAIT_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.ReplicaWaitTimeout = rwt

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate checks for internally-consistent values.
func (c Config) Validate() error {
	if c.Endpoint == "" {
		return fmt.Errorf("store: Endpoint is required")
	}
	if c.DB < 0 || c.DB > 15 {
		return fmt.Errorf("store: DB=%d out of range 0..15", c.DB)
	}
	if c.DialTimeout <= 0 {
		return fmt.Errorf("store: DialTimeout must be > 0, got %v", c.DialTimeout)
	}
	if c.MinReplicas < 0 {
		return fmt.Errorf("store: MinReplicas must be >= 0, got %d", c.MinReplicas)
	}
	if c.MinReplicas > 0 && c.ReplicaWaitTimeout <= 0 {
		return fmt.Errorf("store: MinReplicas>0 requires ReplicaWaitTimeout > 0")
	}
	return nil
}
