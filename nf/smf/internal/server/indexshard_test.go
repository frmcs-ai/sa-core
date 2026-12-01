// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoReaderBypassesTheIndexShards fails the PR, not the rung.
//
// The per-UPF session index is SHARDED across indexShards records
// (indexShardKey). Writers go through indexAddKey; readers must go
// through indexRefs, which fans out over every shard plus the legacy
// unsharded record.
//
// A reader that calls GetRecord(storageN4Index, h.indexKey()) directly
// fetches only the pre-sharding record -- empty on a sharded estate --
// and then does something quietly catastrophic with the empty result:
//
//	RestoreN4Sessions  restores NOTHING after a UPF restart, and
//	                   reports success
//	ownedSessions      concludes this SMF owns no addresses, and lets
//	                   in-use leases lapse
//	findByCPSEID       reports a live session as unknown
//
// All three shipped that way in the same change that added sharding.
// The recovery tests caught it; this makes the invariant explicit so
// the next reader does not have to rediscover it.
func TestNoReaderBypassesTheIndexShards(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	// The only legitimate direct accesses live in the index helpers
	// themselves.
	const helpers = "recovery.go"
	var offenders []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") ||
			strings.HasSuffix(name, "_test.go") || name == helpers {
			continue
		}
		b, rErr := os.ReadFile(filepath.Join(dir, name))
		if rErr != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "storageN4Index") &&
				strings.Contains(line, "GetRecord") {
				offenders = append(offenders, name+": "+strings.TrimSpace(line))
			}
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("readers bypassing the sharded index:\n  %s\n"+
			"  The index is sharded across indexShards records; a direct\n"+
			"  GetRecord on h.indexKey() sees only the legacy unsharded\n"+
			"  record and silently returns an EMPTY set. Use h.indexRefs.",
			strings.Join(offenders, "\n  "))
	}
}
