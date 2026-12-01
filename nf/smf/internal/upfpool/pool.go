// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package upfpool holds the SMF's UPF fleet (Phase 2 of the scale
// program): the set of independent, NRF-discovered PDU-session
// anchors, each with its own N4 association, its own DISJOINT UE-IP
// carve-out, and its own served DNN/S-NSSAI set.
//
// Selection follows TS 23.501 §6.3.3 in the dimensions this core
// models today: DNN + S-NSSAI capability filter, then operator
// priority (lower wins, TS 29.510 profile priority), then round-robin
// among equals. Load-based selection (PFCP Load/Overload Control) is
// the documented follow-on.
//
// The pool is deliberately in-memory and per-SMF-replica: it is a
// CACHE of NRF state (refreshed on a ticker), never the truth. The
// truth for "which UPF anchors THIS session" is the SM context in
// UDSF (SMContext.UpfID) — any replica resolves a session's anchor
// from there, which is what keeps the SMF stateless.
package upfpool

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// UPF is one fleet member.
type UPF struct {
	// ID is the stable anchor key stored in SM contexts and the ipam
	// ledger's upf column. The NRF NfInstanceId string in fleet mode;
	// "" for the legacy static anchor.
	ID       string
	Name     string
	N4Addr   string
	UECIDR   string
	DNNs     []string // served DNNs; empty = serves every DNN
	SNssais  []string // served "sst-sd" tokens; empty = serves every slice
	Priority int      // lower = preferred (TS 29.510 priority)

	// ServiceArea is the set of TAIs this UPF serves, as
	// "<mcc><mnc>-<tac>" tokens. Empty means "anywhere", which keeps a
	// single-region deployment byte-identical.
	//
	// WHY LOCALITY IS A SELECTION INPUT. TS 23.501 §6.3.3 lists UE
	// location among the UPF-selection inputs, alongside DNN and
	// S-NSSAI, and it is the one that decides whether a session's user
	// plane is local or backhauled. Selecting purely by DNN/slice is
	// invisible in one region and a correctness problem across several:
	// a UE gets an anchor on another continent and keeps it for the
	// life of the session, so every region added makes it worse. That
	// is an architecture that resists geographic scaling — see
	// docs/ARCHITECTURE-AT-500M.md §3.5.
	ServiceArea []string

	// Client is the UPF's N4/PFCP client and Alloc its UE-IP
	// allocator — both typed `any` here to avoid an import cycle with
	// the server package, which asserts them back to its own N4Client
	// / IPAllocator interfaces.
	Client any
	Alloc  any
}

// ServesTAI reports whether this UPF's service area covers the TAI.
// An empty service area serves everywhere, so an unconfigured fleet
// behaves exactly as it did before locality existed.
func (u *UPF) ServesTAI(tai string) bool {
	if len(u.ServiceArea) == 0 || tai == "" {
		return true
	}
	for _, t := range u.ServiceArea {
		if strings.EqualFold(strings.TrimSpace(t), tai) {
			return true
		}
	}
	return false
}

// ServesDNN reports whether the UPF serves the DNN.
func (u *UPF) ServesDNN(dnn string) bool {
	if len(u.DNNs) == 0 {
		return true
	}
	for _, d := range u.DNNs {
		if d == dnn {
			return true
		}
	}
	return false
}

// canonSnssai normalizes an "sst-sd" token so differently-rendered SDs
// compare equal: "1-000001", "1-1" and "1-0x01" are the same slice (SD is
// a 3-octet value with several textual renderings across NAS/NGAP/SBI).
//
// TS 23.003 V19.6.0 §28.4.2: "In certain protocols, the SD field is not
// included to indicate that no SD value is associated with the SST." So a
// token with NO "-sd" part is the no-SD slice and stays the bare SST — but
// a PRESENT SD is re-rendered to canonical 3-octet hex ("%06x"), which
// keeps a present SD of 000000 a DISTINCT slice rather than folding it
// into the no-SD form. (The reserved value FFFFFF is rejected upstream at
// the AMF/NSSF S-NSSAI ingest; if it ever reaches here it simply matches
// no real served slice.)
func canonSnssai(tok string) string {
	sst, sd, hasSD := tok, "", false
	if i := strings.IndexByte(tok, '-'); i >= 0 {
		sst, sd, hasSD = tok[:i], tok[i+1:], true
	}
	sst = strings.TrimSpace(sst)
	sd = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(sd)), "0x")
	if !hasSD || sd == "" {
		return sst
	}
	if v, err := strconv.ParseUint(sd, 16, 24); err == nil {
		return fmt.Sprintf("%s-%06x", sst, v)
	}
	// Unparseable SD: compare on the trimmed literal rather than dropping
	// it, which would wrongly collapse it into the no-SD (bare-SST) form.
	return sst + "-" + sd
}

// ServesSnssai reports whether the UPF serves the "sst-sd" token
// (canonicalized comparison).
func (u *UPF) ServesSnssai(tok string) bool {
	if tok == "" || len(u.SNssais) == 0 {
		return true
	}
	want := canonSnssai(tok)
	for _, s := range u.SNssais {
		if canonSnssai(s) == want {
			return true
		}
	}
	return false
}

// Pool is the fleet registry.
type Pool struct {
	mu   sync.RWMutex
	upfs map[string]*UPF
	rr   atomic.Uint64
}

// New builds an empty pool.
func New() *Pool {
	return &Pool{upfs: make(map[string]*UPF)}
}

// Put adds or replaces a fleet member (discovery refresh path).
func (p *Pool) Put(u *UPF) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.upfs[u.ID] = u
}

// Get resolves an anchor by its stored ID; nil if unknown.
func (p *Pool) Get(id string) *UPF {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.upfs[id]
}

// Len reports the fleet size.
func (p *Pool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.upfs)
}

// All returns a snapshot of the fleet.
func (p *Pool) All() []*UPF {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*UPF, 0, len(p.upfs))
	for _, u := range p.upfs {
		out = append(out, u)
	}
	return out
}

// Select picks the anchor UPF for (dnn, snssai) — capability filter,
// then lowest priority value, then round-robin among the tied set so
// equal-priority anchors share load ACTIVE-ACTIVE.
func (p *Pool) Select(dnn, snssaiTok string) (*UPF, error) {
	return p.SelectAt(dnn, snssaiTok, "")
}

// SelectAt is Select with the UE's TAI as a LOCALITY PREFERENCE.
//
// Locality is a preference, not a filter. A UE in a TAI no UPF claims
// must still get a session — refusing would turn a topology gap into
// an outage — so the selection falls back outward: local candidates
// first, and if none, the whole DNN/slice-eligible set. That ordering
// is the whole design: it cannot make anything worse than the
// locality-blind behaviour, and it makes the common case local.
//
// tai == "" (the current caller, until Nsmf CreateSMContext carries
// ueLocation) behaves exactly as Select always did.
func (p *Pool) SelectAt(dnn, snssaiTok, tai string) (*UPF, error) {
	p.mu.RLock()
	var cands, local []*UPF
	for _, u := range p.upfs {
		if !u.ServesDNN(dnn) || !u.ServesSnssai(snssaiTok) {
			continue
		}
		cands = append(cands, u)
		// A UPF with NO service area is "anywhere" — it must not
		// out-rank one that explicitly claims this TAI, or configuring
		// locality on some members would be defeated by the members
		// that have none.
		if tai != "" && len(u.ServiceArea) > 0 && u.ServesTAI(tai) {
			local = append(local, u)
		}
	}
	p.mu.RUnlock()
	if len(cands) == 0 {
		return nil, fmt.Errorf("upfpool: no UPF serves dnn=%q snssai=%q", dnn, snssaiTok)
	}
	if len(local) > 0 {
		cands = local
	}
	// Deterministic order, best (lowest) priority tier first.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].Priority != cands[j].Priority {
			return cands[i].Priority < cands[j].Priority
		}
		return cands[i].ID < cands[j].ID
	})
	best := cands[0].Priority
	tier := cands[:0]
	for _, u := range cands {
		if u.Priority == best {
			tier = append(tier, u)
		}
	}
	return tier[p.rr.Add(1)%uint64(len(tier))], nil
}
