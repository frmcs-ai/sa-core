// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"strings"
	"testing"
)

// hashedPart returns the substring Valkey Cluster actually feeds to
// CRC16 when routing a key — the Redis Cluster hash-tag rule: if there
// is a '{', and a '}' after it, and something between them, only that
// something is hashed; otherwise the whole key is.
//
// The tests assert on THIS rather than on a slot number. Two keys share
// a slot exactly when they share a hashed part, so this is the property
// that decides routing, and unlike a slot number it does not require
// reimplementing CRC16 to check our own tagging against — which would
// be circular. (go-redis keeps its slot function internal, so it cannot
// be borrowed.)
func hashedPart(key string) string {
	i := strings.Index(key, "{")
	if i < 0 {
		return key
	}
	j := strings.Index(key[i+1:], "}")
	if j <= 0 {
		return key
	}
	return key[i+1 : i+1+j]
}

// sameSlot reports whether two keys are guaranteed to route together.
func sameSlot(a, b string) bool { return hashedPart(a) == hashedPart(b) }

// The whole reason for hash tagging: every record for one UE must land
// on ONE shard. Record IDs are SUPIs for UE context, so the AMF
// context, the SM context and the policy record for a subscriber have
// to share a slot — otherwise a UE's state is smeared across the
// cluster and any future multi-record operation on that UE becomes a
// cross-slot error rather than a slow query.
func TestHashTag_AllRecordsForOneUEShareASlot(t *testing.T) {
	const supi = "imsi-001010000000001"
	amf := keyTagged("5gc", "amf-context", supi, true)
	sm := keyTagged("5gc", "sm-context", supi, true)
	pol := keyTagged("5gc", "policy", supi, true)

	if !sameSlot(amf, sm) || !sameSlot(sm, pol) {
		t.Fatalf("one UE's records route apart: amf=%q sm=%q policy=%q",
			hashedPart(amf), hashedPart(sm), hashedPart(pol))
	}
	// And the thing being hashed is the UE identity itself, not some
	// prefix that happens to be shared.
	if got := hashedPart(amf); got != supi {
		t.Fatalf("hashed part = %q, want the SUPI %q", got, supi)
	}
}

// And without the tag they do NOT — which is the behaviour being fixed,
// pinned so nobody "simplifies" the braces away believing they are
// cosmetic.
func TestWithoutHashTag_OneUEsRecordsScatter(t *testing.T) {
	const supi = "imsi-001010000000001"
	amf := keyTagged("5gc", "amf-context", supi, false)
	sm := keyTagged("5gc", "sm-context", supi, false)
	if sameSlot(amf, sm) {
		t.Fatal("untagged keys must hash on the WHOLE key, so these differ")
	}
}

// Different UEs must SPREAD. If the tag accidentally captured a
// constant (say the realm) every key in the core would hash to one
// slot and the cluster would have one hot shard and N idle ones — a
// failure that looks like "sharding didn't help" rather than like a
// bug.
func TestHashTag_DifferentUEsSpreadAcrossSlots(t *testing.T) {
	seen := map[string]bool{}
	supis := []string{
		"imsi-001010000000001", "imsi-001010000000002", "imsi-001010000000003",
		"imsi-001010000000004", "imsi-001010000000005", "imsi-001010000000006",
		"imsi-001010000000007", "imsi-001010000000008",
	}
	for _, s := range supis {
		seen[hashedPart(keyTagged("5gc", "amf-context", s, true))] = true
	}
	if len(seen) != len(supis) {
		t.Fatalf("8 SUPIs produced only %d distinct hash keys — the tag is not varying with the UE", len(seen))
	}
}

// The tag must not change what the key IDENTIFIES, only how it hashes.
// A record ID containing a slash or a colon still has to round-trip
// through url.PathEscape and stay distinct from its neighbours.
func TestHashTag_DoesNotBreakEscaping(t *testing.T) {
	a := keyTagged("5gc", "ctx", "weird/id:1", true)
	b := keyTagged("5gc", "ctx", "weird", true)
	if a == b {
		t.Fatal("escaping collapsed two distinct record IDs to one key")
	}
	// The braces wrap the ESCAPED id, so the tag content is exactly the
	// record identity and nothing else.
	if got := keyTagged("r", "s", "abc", true); got != "nudsf:dr:r/s/{abc}" {
		t.Fatalf("key = %q, want the id wrapped in braces", got)
	}
}

// Tagging off must be byte-identical to the pre-cluster key, or turning
// the flag on/off silently orphans every existing record without any
// signal that it happened.
func TestHashTagOff_IsByteIdenticalToLegacy(t *testing.T) {
	legacy := key("5gc", "amf-context", "imsi-001010000000001")
	untagged := keyTagged("5gc", "amf-context", "imsi-001010000000001", false)
	if legacy != untagged {
		t.Fatalf("legacy=%q untagged=%q — the default changed", legacy, untagged)
	}
	if want := "nudsf:dr:5gc/amf-context/imsi-001010000000001"; legacy != want {
		t.Fatalf("legacy key = %q, want %q", legacy, want)
	}
}

// A tagged key is a DIFFERENT key from its untagged form. This is the
// flag-day property: flipping HashTagRecords on a live store makes
// existing records unreachable. UE context is rebuilt by
// re-registration so the cost is a re-attach, not data loss — but it
// must be a planned event, and this test exists so the consequence is
// stated in code and not discovered in production.
func TestTaggedAndUntagged_AreDifferentKeys(t *testing.T) {
	if keyTagged("r", "s", "id", true) == keyTagged("r", "s", "id", false) {
		t.Fatal("tagging must change the key; if it did not, this whole flag would be a no-op")
	}
}
