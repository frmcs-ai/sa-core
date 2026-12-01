// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package saturation answers one operational question per NF: how close
// is this instance to the point where it stops keeping up, and WHICH
// resource gets there first?
//
// # WHY A DEDICATED CONCEPT
//
// Utilisation alone does not predict failure. An NF at 40% CPU can be
// failing because a downstream connection pool is exhausted and every
// request is queued behind it — which is exactly what happened to the
// AMF at the 10,000-UE rung: CPU was idle, the process looked healthy,
// and registrations were failing because the UDSF HTTP client held two
// idle connections per host. Nothing in a CPU or request-rate metric
// says that. A saturation metric on the pool does.
//
// So this package models the USE method's third term explicitly
// (utilisation, saturation, errors): every source reports what it is
// USING against its CAPACITY, and separately how much work is QUEUED
// waiting for it. Queued work is the leading indicator; utilisation is
// the lagging one.
//
// # THE BINDING SOURCE
//
// An NF's saturation is the MAXIMUM over its sources, not the average
// — a fleet is only as fast as whatever runs out first, and averaging
// hides it. The Report therefore always names the binding source, so
// the reading is a diagnosis ("0.83, bound by udsf-pool") rather than
// a number. This is deliberately the same idea the capacity model in
// scaling/core uses to decide what to buy: find what binds, report it
// by name, and do not average it away.
//
// WHAT CONSUMES THIS
//
//   - Prometheus, via the Collector below.
//   - Operators, via the JSON/text endpoint in handler.go.
//   - The AMF's Relative AMF Capacity (nf/amf/capacity.go): the gNB
//     load-balances across an AMF set on a weight we advertise, so
//     feeding that weight from real local saturation closes the loop —
//     an AMF near its binding limit tells the RAN to send it less.
//   - Policy-bounded autoscaling and the AI advisory layer above it.
package saturation

import (
	"math"
	"sort"
	"sync"
)

// Sample is one observation of a saturable resource.
type Sample struct {
	// Used and Capacity give utilisation. Capacity <= 0 means the
	// resource has no known ceiling, in which case the source reports
	// Queued only and contributes no utilisation to the NF score —
	// better to say "unknown" than to invent a denominator.
	Used     float64
	Capacity float64

	// Queued is work waiting for this resource: requests blocked on a
	// connection, items backed up in a channel, callers parked on a
	// semaphore. This is the USE method's "saturation" proper and it
	// rises BEFORE utilisation pins, which is what makes it useful.
	Queued float64

	// Unit labels Used/Capacity for humans ("conns", "requests",
	// "goroutines"). Never parsed.
	Unit string
}

// Utilization returns Used/Capacity clamped at zero below, and NOT
// clamped above: a source reporting 1.4 is meaningfully worse than one
// reporting 1.0, and flattening them would hide how deep a hole the NF
// is in. Returns 0 when Capacity is unknown.
func (s Sample) Utilization() float64 {
	if s.Capacity <= 0 {
		return 0
	}
	u := s.Used / s.Capacity
	if u < 0 || math.IsNaN(u) {
		return 0
	}
	if math.IsInf(u, 1) {
		return math.MaxFloat64
	}
	return u
}

// Bounded reports whether this sample has a known capacity.
func (s Sample) Bounded() bool { return s.Capacity > 0 }

// Level is a coarse band for alerting and for the operator view.
// Thresholds are deliberately conservative: an NF at 0.70 of its
// binding resource has already lost most of its burst headroom,
// because arrival is bursty and service time is not.
type Level string

const (
	LevelOK        Level = "ok"        // < 0.70
	LevelWatch     Level = "watch"     // 0.70 .. 0.85
	LevelHot       Level = "hot"       // 0.85 .. 0.95
	LevelSaturated Level = "saturated" // >= 0.95
)

// LevelFor maps a utilisation ratio onto a band.
func LevelFor(u float64) Level {
	switch {
	case u >= 0.95:
		return LevelSaturated
	case u >= 0.85:
		return LevelHot
	case u >= 0.70:
		return LevelWatch
	default:
		return LevelOK
	}
}

// Severity gives the band a sortable rank (0 = ok).
func (l Level) Severity() int {
	switch l {
	case LevelSaturated:
		return 3
	case LevelHot:
		return 2
	case LevelWatch:
		return 1
	default:
		return 0
	}
}

// Source is one saturable resource inside an NF.
//
// Sample is called on every scrape and every operator request, so it
// must be cheap and non-blocking — read atomics, do not take the lock
// that the hot path needs. A Source that blocks turns an observability
// endpoint into an outage.
type Source interface {
	Name() string
	Sample() Sample
}

// SourceFunc adapts a closure to Source.
type SourceFunc struct {
	SourceName string
	Fn         func() Sample
}

func (f SourceFunc) Name() string   { return f.SourceName }
func (f SourceFunc) Sample() Sample { return f.Fn() }

// SourceReport is one source's contribution to a Report.
type SourceReport struct {
	Name        string  `json:"name"`
	Used        float64 `json:"used"`
	Capacity    float64 `json:"capacity"`
	Queued      float64 `json:"queued"`
	Unit        string  `json:"unit,omitempty"`
	Utilization float64 `json:"utilization"`
	Bounded     bool    `json:"bounded"`
	Level       Level   `json:"level"`
}

// Report is the whole-NF view at one instant.
type Report struct {
	NF string `json:"nf"`

	// Saturation is the maximum utilisation across all BOUNDED
	// sources. Unbounded sources cannot contribute — see Sample.
	Saturation float64 `json:"saturation"`

	// Binding names the source that produced Saturation. Empty when no
	// source is bounded, which is itself worth surfacing: it means the
	// NF has no idea what its own limit is.
	Binding string `json:"binding"`

	Level Level `json:"level"`

	// TotalQueued sums queued work across sources. Non-zero here with
	// low Saturation is the classic early warning: something is
	// backing up before any utilisation gauge has moved.
	TotalQueued float64        `json:"totalQueued"`
	Sources     []SourceReport `json:"sources"`
}

// Registry holds an NF's saturation sources.
//
// Safe for concurrent use. Sources are normally registered once during
// startup, but late registration is allowed so an optional subsystem
// can add its own when it is actually wired.
type Registry struct {
	nf string

	mu      sync.RWMutex
	sources map[string]Source
	order   []string
}

// New returns a Registry labelled with the NF's name ("amf", "smf").
func New(nf string) *Registry {
	return &Registry{nf: nf, sources: map[string]Source{}}
}

// NF returns the registry's NF label.
func (r *Registry) NF() string { return r.nf }

// Add registers a source. Re-registering a name replaces it and keeps
// the original position, so a subsystem that rebuilds its gauge does
// not shuffle the operator's view.
func (r *Registry) Add(s Source) {
	if s == nil || s.Name() == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, seen := r.sources[s.Name()]; !seen {
		r.order = append(r.order, s.Name())
	}
	r.sources[s.Name()] = s
}

// AddFunc registers a closure-backed source.
func (r *Registry) AddFunc(name string, fn func() Sample) {
	r.Add(SourceFunc{SourceName: name, Fn: fn})
}

// Remove drops a source.
func (r *Registry) Remove(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sources[name]; !ok {
		return
	}
	delete(r.sources, name)
	for i, n := range r.order {
		if n == name {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
}

// Snapshot samples every source and computes the NF-level view.
func (r *Registry) Snapshot() Report {
	r.mu.RLock()
	srcs := make([]Source, 0, len(r.order))
	for _, n := range r.order {
		if s, ok := r.sources[n]; ok {
			srcs = append(srcs, s)
		}
	}
	r.mu.RUnlock()

	rep := Report{NF: r.nf, Level: LevelOK, Sources: make([]SourceReport, 0, len(srcs))}
	for _, s := range srcs {
		smp := s.Sample()
		u := smp.Utilization()
		sr := SourceReport{
			Name: s.Name(), Used: smp.Used, Capacity: smp.Capacity,
			Queued: smp.Queued, Unit: smp.Unit,
			Utilization: u, Bounded: smp.Bounded(), Level: LevelFor(u),
		}
		if !smp.Bounded() {
			// An unbounded source has no utilisation to report, so it
			// must not claim LevelOK either -- that would read as "this
			// is fine" when the truth is "nobody knows".
			sr.Level = LevelOK
			sr.Utilization = 0
		}
		rep.Sources = append(rep.Sources, sr)
		rep.TotalQueued += smp.Queued

		if smp.Bounded() && u > rep.Saturation {
			rep.Saturation = u
			rep.Binding = s.Name()
		}
	}
	rep.Level = LevelFor(rep.Saturation)

	// Worst-first: the operator view and any log line should lead with
	// whatever is closest to binding.
	sort.SliceStable(rep.Sources, func(i, j int) bool {
		return rep.Sources[i].Utilization > rep.Sources[j].Utilization
	})
	return rep
}
