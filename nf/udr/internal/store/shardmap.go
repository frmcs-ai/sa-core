// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"fmt"
	"strconv"
	"strings"
)

// ShardSpec is one parsed shard-map entry, before its backend exists.
// Parsing is separated from construction so a bad map is rejected
// before any database connection is attempted — a startup that fails on
// a typo should fail in milliseconds, not after N dial timeouts.
type ShardSpec struct {
	Lo, Hi uint64
	Region string
	DSN    string
	// MigrateDSN is where SCHEMA MIGRATIONS for this shard run. It
	// may equal DSN, but it remains explicit so the runtime path cannot
	// silently become the migration path when configuration is incomplete.
	// It must differ when the runtime path goes through a
	// transaction-mode pooler, which breaks golang-migrate's
	// session-scoped advisory lock (see platform/db.MigrateDSNEnv).
	MigrateDSN string
}

// ParseShardMap reads the UDR shard map.
//
// Format — one shard per entry, semicolon-separated, fields
// pipe-separated:
//
//	<loIMSI>-<hiIMSI>|<region>|<dsn>|<migrateDsn> ; ...
//
// The fourth field is REQUIRED and is the shard's DIRECT DSN, used for
// schema migrations only. It differs when <dsn> points at a
// transaction-mode pooler: golang-migrate guards a run with a
// session-scoped pg_advisory_lock, and transaction pooling silently
// destroys that guarantee (platform/db.MigrateDSNEnv explains how).
// For an unpooled shard, repeat <dsn>; explicit duplication is safer than
// silently selecting a credential or endpoint the operator did not name.
//
// e.g.
//
//	001010000000000-001010999999999|eu-west|postgres://udr@pool-w/udr|postgres://udr@pg-w/udr;
//	001011000000000-001011999999999|eu-east|postgres://udr@pg-e/udr|postgres://udr@pg-e/udr
//
// Pipe and semicolon are the separators precisely because a Postgres
// DSN contains ':', '/', '@', '?' and '&' but not these — so the DSN
// needs no escaping and cannot be silently truncated by the parser.
//
// Bounds are INCLUSIVE and given as full IMSIs rather than prefixes.
// A prefix map reads more compactly and is worse: "00101" and "001010"
// are both valid prefixes with one containing the other, so a prefix
// map can express an overlap that looks correct at a glance. Explicit
// bounds make an overlap arithmetic, which NewSharded then refuses.
func ParseShardMap(raw string) ([]ShardSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []ShardSpec
	for _, entry := range strings.Split(raw, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		fields := strings.Split(entry, "|")
		if len(fields) != 4 {
			return nil, fmt.Errorf(
				"udr shard map: entry %q needs 4 pipe-separated fields "+
					"(range|region|dsn|migrateDsn), got %d",
				entry, len(fields))
		}
		lo, hi, err := parseRange(strings.TrimSpace(fields[0]))
		if err != nil {
			return nil, err
		}
		region := strings.TrimSpace(fields[1])
		if region == "" {
			// The region is what an incident names. An unlabelled shard
			// turns "eu-west is down" back into "some subscribers are
			// failing", which is the whole thing this map exists to
			// prevent — so it is required, not defaulted.
			return nil, fmt.Errorf("udr shard map: entry %q has no region label", entry)
		}
		dsn := strings.TrimSpace(fields[2])
		if dsn == "" {
			return nil, fmt.Errorf("udr shard map: shard %s has no DSN", region)
		}
		migDSN := strings.TrimSpace(fields[3])
		if migDSN == "" {
			return nil, fmt.Errorf(
				"udr shard map: shard %s has no migration DSN", region)
		}
		out = append(out, ShardSpec{
			Lo: lo, Hi: hi, Region: region, DSN: dsn, MigrateDSN: migDSN,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("udr shard map: %q parsed to no shards", raw)
	}
	return out, nil
}

func parseRange(s string) (uint64, uint64, error) {
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("udr shard map: range %q must be lo-hi", s)
	}
	l, err := strconv.ParseUint(strings.TrimSpace(lo), 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("udr shard map: range %q: bad low bound: %w", s, err)
	}
	h, err := strconv.ParseUint(strings.TrimSpace(hi), 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("udr shard map: range %q: bad high bound: %w", s, err)
	}
	if l > h {
		return 0, 0, fmt.Errorf("udr shard map: range %q is inverted", s)
	}
	return l, h, nil
}
