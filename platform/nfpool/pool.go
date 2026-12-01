// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nfpool is consumer-side NF instance selection — TS 23.501
// Annex E Model B, "Direct Communication with NRF-based discovery".
//
// # WHY THIS EXISTS
//
// The estate believed it was doing Model B and was doing Model A.
// nf/amf/app.go discovered SMF instances through the NRF and then
// collapsed the whole SearchResult to ONE base URL — which resolved to
// a Kubernetes ClusterIP Service. That is not NF-instance selection; it
// re-derives a virtual IP that discovery was supposed to replace.
//
// It survived because HTTP/1.1 hid it. One request per connection meant
// a consumer opened many connections to that VIP, and kube-proxy — an
// L4 balancer that balances CONNECTIONS — spread them across the
// producer's pods. The load balancing was accidental, done by the
// network, and it was invisible because it worked.
//
// h2c removed it. Multiplexing means one connection carries every
// request, so each consumer POD pins to exactly one producer POD for
// its lifetime. Measured on a 150,000-session rung, cumulative
// CPU-seconds per pod:
//
//	smf   894  15  15  12  2424  14  17  2721   -> 98.8% on 3 of 8
//	udm    84 905  43                           -> 87.7% on 1 of 3
//	udr     1   1 790                           -> 99.7% on 1 of 3
//	amf   757 732 1408 1373 1400 609 705        -> balanced
//
// The AMF is the control: it is reached over SCTP/N2, not SBI, and it
// is the only fleet that balanced. Every fleet reached over SBI was
// concentrated.
//
// # IT CASCADES, WHICH IS THE PART THAT BITES
//
// Severity is set by the CONSUMER fleet size. Seven AMF pods hold seven
// connections, so seven of eight UDSF pods stayed busy and UDSF looked
// healthy. But the UDM was already down to one working pod, and the UDM
// is the only consumer of the UDR — so one UDM connection reached one
// UDR pod, and a three-replica UDR fleet ran 99.7% on a single replica.
// Each hop narrows the fan-out of the next.
//
// # WHAT THIS PACKAGE DOES
//
// Holds the NRF-discovered instances of one target NF type and picks
// one PER REQUEST, by the rules TS 29.510 §6.1.6.2.2 actually defines:
// nfStatus gates candidacy, priority selects a tier (lower value wins),
// and capacity weights the distribution within that tier.
//
// It is deliberately a shared package rather than a fix in the AMF.
// platform/observability/saturation/sbi.go states the rule after the
// last copy-paste defect of this shape: "the fix must be a shared
// constructor, or the next NF repeats it." AMF->SMF is merely where it
// was measured; UDM->UDR is worse.
package nfpool

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// StatusRegistered is the only nfStatus a consumer may select.
//
// TS 29.510 §6.1.6.2.2: an NF that misses its heartBeatTimer is moved
// to SUSPENDED and then DEREGISTERED. Selecting a SUSPENDED instance
// sends live traffic at a producer the NRF has already judged unfit.
const StatusRegistered = "REGISTERED"

// defaultPriority is what an instance gets when its profile omits the
// field. TS 29.510 allows 0-65535 with LOWER meaning more preferred, so
// an unset priority must not silently become 0 — that would make every
// profile without the field beat every profile that set it. Mid-range
// keeps an unspecified instance selectable but never preferential.
const defaultPriority = 32768

// DefaultPriority is exported for discovery adapters, which must apply
// the same default rather than letting an absent field become 0.
const DefaultPriority = defaultPriority

// defaultCapacity is the weight for a profile that omits capacity.
// Non-zero, or an all-unset fleet would have zero total weight and no
// instance could ever be chosen.
const defaultCapacity = 1

// maxRing bounds the expanded selection ring. Capacity is 0-65535, so
// naive weight expansion could allocate a 65,535-entry slice per
// instance; the weights are normalised to fit this instead.
const maxRing = 4096

// Instance is one discovered producer.
type Instance struct {
	// ID is the nfInstanceId. Stable across refreshes, which is what
	// lets the in-use gauge count DISTINCT producers.
	ID string
	// Scheme and Host are what the balancer rewrites a request to.
	// Host carries "host:port".
	Scheme string
	Host   string

	Priority int // lower = preferred (TS 29.510 §6.1.6.2.2)
	Capacity int // higher = more preferred; weights the tier
	Load     int // 0-100, dynamic; reported, not yet selected on

	// Status is the profile's nfStatus. Only StatusRegistered is
	// selectable. Empty is treated as REGISTERED so a DiscoverFunc that
	// has already filtered, or a profile from an NRF that omits the
	// field, is not silently excluded — the failure mode of a
	// too-strict filter here is an empty pool, which is worse than the
	// one it prevents.
	Status string
}

// DiscoverFunc returns the current candidate set. Injected rather than
// imported so this package does not depend on infra/nrfreg — the NFs
// that consume it already hold a discovery client.
type DiscoverFunc func(ctx context.Context) ([]Instance, error)

// Config configures a Pool.
type Config struct {
	// Target is the producer NF type, for logs and metrics ("SMF").
	Target string
	// Discover supplies candidates. Required.
	Discover DiscoverFunc
	// RefreshInterval between discovery sweeps. 0 => 30s.
	//
	// This is the window in which a scaled-out producer starts
	// receiving traffic, so it trades reaction time against NRF load.
	// The NRF has a discovery cache in front of it, so 30s of consumers
	// asking is cheap.
	RefreshInterval time.Duration
	Logger          *slog.Logger
}

// Pool holds the candidate set for one target NF type.
type Pool struct {
	cfg Config
	log *slog.Logger

	mu   sync.RWMutex
	ring []*Instance // pre-expanded, capacity-weighted
	all  []*Instance // the discovered set, for reporting

	rr atomic.Uint64

	// seen tracks which instance IDs have actually been SELECTED. This
	// is the gauge whose absence let the concentration run for months:
	// nothing compared instances-used against instances-discovered, so
	// "3 of 8 pods are doing everything" was not a number anyone could
	// have read off the estate.
	seenMu sync.Mutex
	seen   map[string]struct{}
}

// New builds a Pool. It does NOT discover; call Refresh or Start.
func New(cfg Config) (*Pool, error) {
	if cfg.Discover == nil {
		return nil, errors.New("nfpool: Discover required")
	}
	if strings.TrimSpace(cfg.Target) == "" {
		return nil, errors.New("nfpool: Target required")
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = config.OperatorDuration("NFPOOL_REFRESH_INTERVAL")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Pool{cfg: cfg, log: cfg.Logger, seen: map[string]struct{}{}}, nil
}

// Refresh runs one discovery sweep and rebuilds the selection ring.
//
// A failed sweep KEEPS the previous ring. Discovery is not on the
// request path, and dropping every producer because one NRF call timed
// out would convert a transient NRF blip into a total outage of this
// consumer — which is strictly worse than routing on a slightly stale
// candidate set.
func (p *Pool) Refresh(ctx context.Context) error {
	found, err := p.cfg.Discover(ctx)
	if err != nil {
		p.log.Warn("nfpool: discovery failed; keeping the previous candidate set",
			"target", p.cfg.Target, "err", err)
		return err
	}
	live := make([]*Instance, 0, len(found))
	suspended := 0
	for i := range found {
		in := found[i]
		if in.Host == "" {
			continue
		}
		// TS 29.510 §6.1.6.2.2 — an NF that misses its heartBeatTimer
		// is moved to SUSPENDED and then DEREGISTERED. Selecting one
		// sends live traffic at a producer the NRF has already judged
		// unfit, and the consumer would discover that as timeouts.
		if in.Status != "" && in.Status != StatusRegistered {
			suspended++
			continue
		}
		if in.Scheme == "" {
			in.Scheme = "http"
		}
		live = append(live, &in)
	}
	if suspended > 0 {
		p.log.Info("nfpool: excluded non-REGISTERED instances",
			"target", p.cfg.Target, "excluded", suspended, "selectable", len(live))
	}
	if len(live) == 0 {
		p.log.Warn("nfpool: discovery returned no selectable instance; keeping the previous set",
			"target", p.cfg.Target)
		return nil
	}
	ring := buildRing(live)

	p.mu.Lock()
	prev := len(p.all)
	p.all, p.ring = live, ring
	p.mu.Unlock()

	if prev != len(live) {
		p.log.Info("nfpool: candidate set changed",
			"target", p.cfg.Target, "instances", len(live), "was", prev,
			"ring", len(ring))
	}
	return nil
}

// run refreshes once, then on the configured interval until ctx ends.
//
// The first refresh is synchronous so a consumer that starts serving
// immediately is already balancing rather than falling through to its
// static endpoint for the first interval.
func (p *Pool) run(ctx context.Context) {
	_ = p.Refresh(ctx)
	go func() {
		t := time.NewTicker(p.cfg.RefreshInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rctx, cancel := context.WithTimeout(ctx, config.OperatorDuration("NFPOOL_REFRESH_REQUEST_TIMEOUT"))
				_ = p.Refresh(rctx)
				cancel()
			}
		}
	}()
}

// Select returns the instance for the next request, or nil when the
// pool holds none.
//
// nil is not an error the caller should fail on: it means "no candidate
// set yet", and the balancer then leaves the request pointed at the
// consumer's configured endpoint. An NF must keep working before the
// NRF answers, and during any window where it does not.
func (p *Pool) Select() *Instance {
	p.mu.RLock()
	ring := p.ring
	p.mu.RUnlock()
	if len(ring) == 0 {
		return nil
	}
	in := ring[p.rr.Add(1)%uint64(len(ring))]

	p.seenMu.Lock()
	if _, ok := p.seen[in.ID]; !ok {
		p.seen[in.ID] = struct{}{}
	}
	p.seenMu.Unlock()
	return in
}

// SelectByID returns the discovered instance with the given
// nfInstanceId, or nil when it is not in the current candidate set.
//
// This is UE-associated routing: some Namf operations are bound to the
// SERVING AMF of the UE, not to "any AMF" (TS 29.518 — the N1N2 that
// triggers paging must reach the pod holding the UE's N2 association;
// on the 1M rung round-robining it meant a 1-in-7 chance the page ever
// reached a gNB the UE camped on, and 500,000 triggered pages produced
// 258 answers). The caller pins the instance via WithInstance and gets
// a hard error when it is gone — a vanished serving AMF means the UE's
// associations are gone with it, and that must surface, not reroute.
func (p *Pool) SelectByID(id string) *Instance {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, in := range p.all {
		if in.ID == id {
			return in
		}
	}
	return nil
}

// Instances returns the discovered set (a copy of the slice header's
// contents is not made — treat the values as read-only).
func (p *Pool) Instances() []*Instance {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*Instance, len(p.all))
	copy(out, p.all)
	return out
}

// Stats reports discovered instances and how many DISTINCT ones have
// been selected since the last call, then resets the distinct set.
//
// Used < Discovered is the concentration signature. It is reported as a
// saturation source by Source() so it appears in the NF's /saturation
// report next to everything else.
func (p *Pool) Stats() (used, discovered int) {
	p.mu.RLock()
	discovered = len(p.all)
	p.mu.RUnlock()

	p.seenMu.Lock()
	used = len(p.seen)
	p.seen = map[string]struct{}{}
	p.seenMu.Unlock()
	return used, discovered
}

// Target is the producer NF type this pool selects.
func (p *Pool) Target() string { return p.cfg.Target }

// buildRing expands instances into a capacity-weighted selection ring.
//
// # WHY A RING RATHER THAN A SORT PER REQUEST
//
// Selection is on the request path of every SBI call in the core, so it
// must not sort, allocate, or take a write lock. The ring is built once
// per refresh and indexed by an atomic counter, which makes Select O(1)
// and lock-free apart from one RLock.
//
// TS 29.510 §6.1.6.2.2 defines the two knobs this honours:
//
//	priority  0-65535, LOWER is more preferred. It is a TIER, not a
//	          weight: a consumer uses the best tier available and only
//	          falls to the next when that tier is empty. Blending
//	          priorities into one weighted set would send a fraction of
//	          traffic to a standby producer that was deliberately ranked
//	          below the active one.
//	capacity  0-65535, HIGHER is more preferred, "expressed as a weight
//	          relative to other NF instances of the same type". That IS
//	          a weight, and it applies within the chosen tier.
func buildRing(live []*Instance) []*Instance {
	cands := make([]*Instance, 0, len(live))
	for _, in := range live {
		cands = append(cands, in)
	}
	// Best (lowest) priority tier only.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].Priority != cands[j].Priority {
			return cands[i].Priority < cands[j].Priority
		}
		return cands[i].ID < cands[j].ID // deterministic
	})
	best := cands[0].Priority
	tier := make([]*Instance, 0, len(cands))
	for _, in := range cands {
		if in.Priority == best {
			tier = append(tier, in)
		}
	}

	// Normalise capacities to a ring that fits maxRing. An all-equal
	// fleet (the common case: nobody sets capacity) collapses to one
	// entry each, i.e. plain round-robin.
	weights := make([]int, len(tier))
	total := 0
	for i, in := range tier {
		w := in.Capacity
		if w <= 0 {
			w = defaultCapacity
		}
		weights[i] = w
		total += w
	}
	g := weights[0]
	for _, w := range weights[1:] {
		g = gcd(g, w)
	}
	if g > 1 {
		total = 0
		for i := range weights {
			weights[i] /= g
			total += weights[i]
		}
	}
	// Still too large: scale down proportionally, never below 1 so no
	// instance is dropped out of the ring entirely.
	if total > maxRing {
		scale := float64(maxRing) / float64(total)
		total = 0
		for i := range weights {
			w := int(float64(weights[i]) * scale)
			if w < 1 {
				w = 1
			}
			weights[i] = w
			total += weights[i]
		}
	}

	// INTERLEAVE rather than concatenate. A ring of AAAABBBBCCCC is
	// still "weighted" on average but delivers four consecutive
	// requests to one producer, which under a bursty arrival pattern is
	// the concentration this package exists to remove.
	ring := make([]*Instance, 0, total)
	remaining := make([]int, len(weights))
	copy(remaining, weights)
	for len(ring) < total {
		placed := false
		for i, in := range tier {
			if remaining[i] > 0 {
				ring = append(ring, in)
				remaining[i]--
				placed = true
			}
		}
		if !placed {
			break
		}
	}
	return ring
}

func gcd(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	if a < 0 {
		return -a
	}
	return a
}

// ---------------------------------------------------------------------
// lifecycle.Component
// ---------------------------------------------------------------------

// Name identifies the pool to lifecycle.Manager.
func (p *Pool) Name() string { return "nfpool-" + lower(p.cfg.Target) }

// Start satisfies lifecycle.Component: it kicks off the refresh loop
// and returns immediately.
//
// A pool is registered as a COMPONENT rather than started by hand
// because this repo has already shipped the other version of this
// mistake twice — pm.go's registration counters and the NRF discovery
// cache both existed, were tested, and were never constructed, so both
// degraded silently to no-ops that passed review. A component the
// manager owns cannot be forgotten at a call site.
func (p *Pool) Start(ctx context.Context) error {
	p.run(ctx)
	return nil
}

// Stop is a no-op: the refresh loop is bound to the Start context.
func (p *Pool) Stop(context.Context) error { return nil }
