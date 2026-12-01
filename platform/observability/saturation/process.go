// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// process.go — the saturation sources EVERY NF has, regardless of what
// it does.
//
// # WHY THESE ARE SHARED AND NOT PER-NF
//
// Until this file existed, saturation was opt-in per NF, and only four
// of twenty-five had any: AMF, SMF, UPF, UDSF. That is not a profile of
// a core, it is a profile of the four NFs somebody remembered. A rung
// that reports "nothing is saturated" while p95 breaches its SLA is
// almost always reporting that the queue is in one of the twenty-one
// nobody measured — the AUSF and UDM are on the critical path of every
// registration, the NRF is on the path of every discovery, and none of
// them could appear in a binding label.
//
// Three sources belong to the PROCESS rather than to any procedure, so
// they are built once here and attached to every NF:
//
//   - goroutines: Go dies at 10,000 OS threads
//   - heap: in-use bytes against GOMEMLIMIT. The production overlay
//     sets GOMEMLIMIT on every NF, which makes this a REAL ceiling, not
//     a guess — and memory is the one resource whose exhaustion is not
//     gradual. A container that reaches its limit is OOM-killed, so the
//     symptom is a restart, and a restart looks like a network fault
//     rather than a capacity finding unless something was watching the
//     approach.
//   - gc-cpu: the fraction of CPU the collector is taking. This is the
//     signal that distinguishes "has memory headroom" from "is buying
//     its headroom back with CPU". A Go process under allocation
//     pressure holds heap near the limit and pays for it in GC assists
//     on the ALLOCATING goroutines — so the latency lands on the
//     request path while the heap gauge still looks survivable.
//
// Read through runtime/metrics rather than runtime.ReadMemStats: the
// latter stops the world, and a saturation endpoint scraped under load
// must not itself perturb the thing being measured.
package saturation

import (
	"runtime/debug"
	"runtime/metrics"
	"sync"
)

// gcCPUCeiling is the fraction of process CPU spent in the collector
// that we call "saturated". Not a runtime limit — a judgement. Go's own
// pacer targets ~25% only in the pathological case; a healthy server
// sits under 5%, and sustained double digits means allocation rate has
// become the NF's real constraint.
const gcCPUCeiling = 0.25

// NewMemorySource reports Go heap in-use against a byte ceiling.
//
// limit <= 0 asks the runtime for GOMEMLIMIT, which is what the
// production overlay sets. If GOMEMLIMIT is also unset the runtime
// reports math.MaxInt64; that is reported as "no known ceiling"
// (Capacity 0) rather than as a denominator of nine exabytes, which
// would render every NF permanently at 0% and quietly useless.
func NewMemorySource(limit int64) Source {
	if limit <= 0 {
		// SetMemoryLimit(-1) is the documented read-only form.
		limit = debug.SetMemoryLimit(-1)
		// The runtime's "unlimited" sentinel. Anything at or above it
		// is not a ceiling anyone chose.
		if limit >= 1<<62 {
			limit = 0
		}
	}
	sampler := newMetricSampler("/memory/classes/heap/objects:bytes")
	return SourceFunc{
		SourceName: "heap",
		Fn: func() Sample {
			return Sample{
				Used:     sampler.uint64(),
				Capacity: float64(limit),
				Unit:     "bytes",
			}
		},
	}
}

// NewGCSource reports the share of CPU going to garbage collection,
// measured OVER THE INTERVAL BETWEEN SCRAPES rather than over the
// process lifetime.
//
// GC cost is invisible in every per-procedure instrument: the assist is
// charged to whichever goroutine happens to be allocating, so it shows
// up as diffuse latency spread across all handlers and belongs to none
// of them. That is why it deserves its own source.
//
// The interval is the whole design. The runtime's counters are
// cumulative, and the obvious implementation — gc_seconds/total_seconds
// since start, which is what ReadMemStats calls GCCPUFraction — is
// dominated by process startup on an NF that is not busy. A freshly
// rolled, completely IDLE AUSF reported exactly that:
//
//   - gc-cpu ... 29.3%   <- binding resource
//
// 29% of the GC budget, on an NF serving no traffic, and it TOOK THE
// BINDING LABEL from every real source in the report. A gauge that
// names itself the constraint on an idle process would have poisoned
// the binding column of every row in the rung — the same failure as an
// unfed gauge reading zero, just in the other direction.
//
// Differencing successive samples fixes it: the reading describes the
// window between the previous scrape and this one, which is the window
// the rung actually cares about. The first sample after start has no
// predecessor and reports 0 rather than inventing a lifetime figure.
func NewGCSource() Source {
	gc := newMetricSampler("/cpu/classes/gc/total:cpu-seconds")
	total := newMetricSampler("/cpu/classes/total:cpu-seconds")
	var (
		mu              sync.Mutex
		prevGC, prevTot float64
		havePrev        bool
	)
	return SourceFunc{
		SourceName: "gc-cpu",
		Fn: func() Sample {
			g, t := gc.float64(), total.float64()
			mu.Lock()
			dg, dt := g-prevGC, t-prevTot
			first := !havePrev
			prevGC, prevTot, havePrev = g, t, true
			mu.Unlock()

			var frac float64
			// dt <= 0 means two scrapes landed inside the same counter
			// tick; report 0 rather than dividing by it.
			if !first && dt > 0 && dg >= 0 {
				frac = dg / dt
			}
			return Sample{
				Used:     frac,
				Capacity: gcCPUCeiling,
				Unit:     "cpu-fraction",
			}
		},
	}
}

// AddProcessSources attaches goroutines, heap, container-memory and
// gc-cpu to reg. Every NF calls this — see NewNF, which does it for you.
//
// container-memory is here rather than in the UPF alone because the
// distinction it draws is not UPF-specific: "heap" measures what the Go
// runtime governs, container-memory measures what the KERNEL enforces.
// Any NF can be killed for the second while the first reads healthy —
// the UPF is merely the one where the gap is largest, because its
// session tables live in C. See cgroup.go.
func AddProcessSources(reg *Registry, goroutineCeiling int) {
	reg.Add(NewGoroutineSource(goroutineCeiling))
	reg.Add(NewMemorySource(0))
	reg.Add(NewContainerMemorySource())
	reg.Add(NewGCSource())
}

// ---------------------------------------------------------------------
// runtime/metrics plumbing
// ---------------------------------------------------------------------

// metricSampler reads one runtime metric. The samples slice is reused
// and guarded, because metrics.Read writes into it and /saturation can
// be scraped concurrently by a probe and by the rung's capture.
type metricSampler struct {
	mu      sync.Mutex
	sample  []metrics.Sample
	present bool
}

func newMetricSampler(name string) *metricSampler {
	s := &metricSampler{sample: []metrics.Sample{{Name: name}}}
	// Confirm the runtime actually publishes it: an unsupported name
	// yields KindBad forever, and silently reporting 0 for a metric
	// this Go version does not have would be a lie with a plausible
	// shape. A missing metric reports "no ceiling" instead.
	metrics.Read(s.sample)
	s.present = s.sample[0].Value.Kind() != metrics.KindBad
	return s
}

func (s *metricSampler) read() metrics.Value {
	s.mu.Lock()
	defer s.mu.Unlock()
	metrics.Read(s.sample)
	return s.sample[0].Value
}

func (s *metricSampler) uint64() float64 {
	if !s.present {
		return 0
	}
	v := s.read()
	if v.Kind() != metrics.KindUint64 {
		return 0
	}
	return float64(v.Uint64())
}

func (s *metricSampler) float64() float64 {
	if !s.present {
		return 0
	}
	v := s.read()
	if v.Kind() != metrics.KindFloat64 {
		return 0
	}
	return v.Float64()
}
