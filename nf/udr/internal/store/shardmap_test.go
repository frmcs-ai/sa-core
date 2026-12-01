// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"strings"
	"testing"
)

func TestParseShardMapEmptyMeansUnsharded(t *testing.T) {
	got, err := ParseShardMap("   ")
	if err != nil || got != nil {
		t.Fatalf("empty map = (%v, %v), want (nil, nil)", got, err)
	}
}

func TestParseShardMapReadsEveryField(t *testing.T) {
	raw := "1010000000-1010999999|eu-west|postgres://u:p@pg-w:5432/udr?sslmode=disable|" +
		"postgres://u:p@pg-w:5432/udr?sslmode=disable;" +
		"1011000000-1011999999|eu-east|postgres://u:p@pg-e:5432/udr?sslmode=disable|" +
		"postgres://u:p@pg-e:5432/udr?sslmode=disable"
	got, err := ParseShardMap(raw)
	if err != nil {
		t.Fatalf("ParseShardMap: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("parsed %d shards, want 2", len(got))
	}
	if got[0].Lo != 1010000000 || got[0].Hi != 1010999999 {
		t.Fatalf("shard 0 range = %d-%d", got[0].Lo, got[0].Hi)
	}
	if got[0].Region != "eu-west" {
		t.Fatalf("shard 0 region = %q", got[0].Region)
	}
	// The separators exist so a DSN needs no escaping — the ':' '/' '@'
	// '?' and '&' in a real DSN must survive intact.
	if !strings.HasSuffix(got[1].DSN, "pg-e:5432/udr?sslmode=disable") {
		t.Fatalf("shard 1 DSN was mangled: %q", got[1].DSN)
	}
}

func TestParseShardMapToleratesWhitespaceAndTrailingSeparator(t *testing.T) {
	raw := " 100-199 | w | dsn-w | migrate-w ;\n 200-299 | e | dsn-e | migrate-e ; "
	got, err := ParseShardMap(raw)
	if err != nil {
		t.Fatalf("ParseShardMap: %v", err)
	}
	if len(got) != 2 || got[0].Region != "w" || got[1].DSN != "dsn-e" {
		t.Fatalf("parsed %+v", got)
	}
}

// The region is what an incident names, so an unlabelled shard is a
// configuration error rather than something to default.
func TestParseShardMapRequiresARegion(t *testing.T) {
	if _, err := ParseShardMap("100-199||dsn|migrate"); err == nil {
		t.Fatal("a shard with no region label was accepted")
	}
}

func TestParseShardMapRejectsMalformedEntries(t *testing.T) {
	cases := map[string]string{
		"missing dsn field": "100-199|w",
		// Exactly 4 fields form the fail-closed credential contract.
		"too many fields":    "100-199|w|dsn|migrate|extra",
		"no range separator": "100199|w|dsn|migrate",
		"inverted range":     "300-100|w|dsn|migrate",
		"non-numeric bound":  "1x0-199|w|dsn|migrate",
		"empty dsn":          "100-199|w|  |migrate",
		"missing migrate":    "100-199|w|dsn",
	}
	for name, raw := range cases {
		if _, err := ParseShardMap(raw); err == nil {
			t.Errorf("%s: %q was accepted", name, raw)
		}
	}
}

// The 4th field exists because a pooled runtime DSN cannot carry
// migrations: golang-migrate's pg_advisory_lock is session scoped and
// transaction pooling voids it silently.
func TestParseShardMap_RequiresMigrationDSN(t *testing.T) {
	const raw = "001010000000000-001010999999999|eu-west|" +
		"postgres://u@pool/udr|postgres://u@direct/udr;" +
		"001011000000000-001011999999999|eu-east|" +
		"postgres://u@direct2/udr|postgres://u@direct2/udr"
	specs, err := ParseShardMap(raw)
	if err != nil {
		t.Fatalf("ParseShardMap: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("got %d shards, want 2", len(specs))
	}
	if specs[0].MigrateDSN != "postgres://u@direct/udr" {
		t.Fatalf("shard 0 MigrateDSN = %q", specs[0].MigrateDSN)
	}
	if specs[0].DSN != "postgres://u@pool/udr" {
		t.Fatalf("the 4th field leaked into DSN: %q", specs[0].DSN)
	}
	if specs[1].MigrateDSN != specs[1].DSN {
		t.Fatalf("explicit direct pair differs: runtime=%q migration=%q", specs[1].DSN, specs[1].MigrateDSN)
	}
}

// A trailing pipe is a truncated config, never a request for a fallback.
func TestParseShardMap_EmptyMigrationDSNIsRejected(t *testing.T) {
	const raw = "001010000000000-001010999999999|eu-west|postgres://u@pool/udr|"
	if _, err := ParseShardMap(raw); err == nil {
		t.Fatal("an empty 4th field was accepted")
	}
}

func TestParseShardMap_FiveFieldsStillRejected(t *testing.T) {
	const raw = "001010000000000-001010999999999|eu-west|a|b|c"
	if _, err := ParseShardMap(raw); err == nil {
		t.Fatal("five fields were accepted")
	}
}
