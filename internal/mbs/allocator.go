// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package mbs

import (
	"fmt"
	"sync"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
)

// Allocator hands out TMGIs within one PLMN's MBMS Service ID range
// (TS 23.247 §7.1.1.2 "TMGI Allocation" — the MB-SMF allocates a TMGI
// on request and releases it when the session ends or its lifetime
// expires). It is the in-memory authority; the integrated MB-SMF
// mirrors the in-use set to the UDSF so allocation survives a pod
// restart (stateless NF invariant) — Reserve rebuilds that set on
// recovery.
type Allocator struct {
	plmn   common.PlmnId
	lo, hi uint32 // inclusive MBMS Service ID range
	mu     sync.Mutex
	inUse  map[uint32]bool
	next   uint32
}

// NewAllocator builds an allocator over the inclusive MBMS Service ID
// range [lo, hi] (each ≤ 0xFFFFFF, lo ≤ hi).
func NewAllocator(plmn common.PlmnId, lo, hi uint32) (*Allocator, error) {
	if lo > hi || hi > 0xFFFFFF {
		return nil, fmt.Errorf("mbs: bad service-id range [%06X,%06X]", lo, hi)
	}
	if plmn.Mcc == "" || plmn.Mnc == "" {
		return nil, fmt.Errorf("mbs: allocator needs a PLMN")
	}
	return &Allocator{
		plmn: plmn, lo: lo, hi: hi,
		inUse: map[uint32]bool{}, next: lo,
	}, nil
}

// Reserve marks a TMGI's service ID in use without allocating a fresh
// one — used on recovery to rebuild the in-use set from persisted MBS
// sessions. A TMGI from another PLMN or outside the range is ignored.
func (a *Allocator) Reserve(t TMGI) {
	if t.PLMN != a.plmn || t.ServiceID < a.lo || t.ServiceID > a.hi {
		return
	}
	a.mu.Lock()
	a.inUse[t.ServiceID] = true
	a.mu.Unlock()
}

// Allocate returns a fresh TMGI, scanning forward from the last
// handout so releases are reused only after a full wrap (reduces
// immediate TMGI reuse, TS 23.247 §7.1.1.2). Errors when the range is
// exhausted.
func (a *Allocator) Allocate() (TMGI, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	span := a.hi - a.lo + 1
	for i := uint32(0); i < span; i++ {
		id := a.lo + (a.next-a.lo+i)%span
		if !a.inUse[id] {
			a.inUse[id] = true
			a.next = a.lo + (id-a.lo+1)%span
			return TMGI{ServiceID: id, PLMN: a.plmn}, nil
		}
	}
	return TMGI{}, fmt.Errorf("mbs: TMGI range [%06X,%06X] exhausted", a.lo, a.hi)
}

// Release returns a TMGI to the pool. Idempotent; a TMGI from another
// PLMN/range is a no-op.
func (a *Allocator) Release(t TMGI) {
	if t.PLMN != a.plmn {
		return
	}
	a.mu.Lock()
	delete(a.inUse, t.ServiceID)
	a.mu.Unlock()
}

// InUse reports how many TMGIs are currently allocated.
func (a *Allocator) InUse() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.inUse)
}
