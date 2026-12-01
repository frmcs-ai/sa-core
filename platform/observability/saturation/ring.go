// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package saturation

import (
	"sort"
	"sync"
)

// atomicRing is a fixed-size ring of recent observations with a
// quantile read.
//
// Deliberately a mutex and not a lock-free ring: the write path here is
// one append per served request, which is nowhere near contended enough
// to justify the complexity, and quantile() has to read a consistent
// snapshot anyway. The invariant that matters is that neither push nor
// quantile ever allocates on the hot path beyond one bounded copy.
type atomicRing struct {
	mu   sync.Mutex
	buf  []int64
	n    int // count written, saturating at len(buf)
	next int
}

func newAtomicRing(size int) atomicRing {
	return atomicRing{buf: make([]int64, size)}
}

func (r *atomicRing) push(v int64) {
	r.mu.Lock()
	r.buf[r.next] = v
	r.next = (r.next + 1) % len(r.buf)
	if r.n < len(r.buf) {
		r.n++
	}
	r.mu.Unlock()
}

// quantile returns the q-th quantile of the retained window, or 0 when
// nothing has been observed yet. An empty window reporting 0 is correct
// here: no traffic means no latency saturation, not unknown saturation.
func (r *atomicRing) quantile(q float64) int64 {
	r.mu.Lock()
	if r.n == 0 {
		r.mu.Unlock()
		return 0
	}
	snap := make([]int64, r.n)
	copy(snap, r.buf[:r.n])
	r.mu.Unlock()

	sort.Slice(snap, func(i, j int) bool { return snap[i] < snap[j] })
	idx := int(q * float64(len(snap)-1))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(snap) {
		idx = len(snap) - 1
	}
	return snap[idx]
}
