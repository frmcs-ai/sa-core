// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package membership

import "hash/fnv"

// score is the rendezvous weight of one member for one shard.
//
// FNV-1a over memberID + separator + shard index. The separator is a
// byte that cannot appear in a Kubernetes pod name, so "smf-1" shard 2
// and "smf-12" shard 0 cannot collide by concatenation — a class of bug
// that shows up as one member quietly holding two members' worth of
// shards and is very hard to see from the outside.
func score(member string, shard int) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(member))
	_, _ = h.Write([]byte{0})
	var b [8]byte
	u := uint64(shard)
	for i := 0; i < 8; i++ {
		b[i] = byte(u >> (8 * i))
	}
	_, _ = h.Write(b[:])
	return h.Sum64()
}

// ownerOf returns the member with the highest score for shard, or ""
// when there are no members.
//
// members must be sorted. Ties break on the member ID, not on slice
// order, so every instance in the set reaches the same answer even if
// their watch events arrived in a different order. A 64-bit tie is
// vanishingly unlikely and costs one string compare to make impossible
// rather than merely improbable — the failure it would cause (two
// instances each believing they own a shard) is exactly the one this
// package exists to prevent.
func ownerOf(members []string, shard int) string {
	best, bestScore := "", uint64(0)
	for _, m := range members {
		s := score(m, shard)
		switch {
		case best == "", s > bestScore:
			best, bestScore = m, s
		case s == bestScore && m < best:
			best = m
		}
	}
	return best
}
