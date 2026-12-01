// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package pm implements 3GPP TS 28.552 performance measurements as
// first-class Prometheus metrics.
//
// # WHY THIS EXISTS
//
// Before this package the estate could tell you how SATURATED a
// resource was but not how many procedures had SUCCEEDED. Answering
// "what is the registration rate?" on a live 1M rung required
// `valkey-cli DBSIZE` and a Postgres row count — forensics, not
// telemetry. Two consequences, both real:
//
//   - Only 2 of 23 NFs registered any custom collector at all. The
//     metrics package doc told operators to "use the oam/pm module's
//     3GPP-named PM counters", and that module did not exist.
//
//   - The OAM GUI shipped 37 HARDCODED KPI values wearing spec
//     citations — RM.RegReqNbr "1284", RM.RegSuccRate "99.4",
//     "Registered subscribers 9 812", each labelled TS 28.552. Nothing
//     computed them. An operator reading that screen was reading
//     string literals.
//
// The saturation surface remains the right tool for "what binds"; it
// located an etcd OOM that was costing 18x throughput. This package is
// the other half: what the core actually DID.
//
// # NAMING
//
// Prometheus metric names must match [a-zA-Z_:][a-zA-Z0-9_:]*, so the
// 3GPP names (RM.RegReqNbr) cannot be used directly. Each metric
// carries its TS 28.552 name and clause in the HELP text instead, so a
// PM consumer — or the OAM GUI — can map back to the spec without a
// separate table drifting out of step:
//
//	mmt_amf_registration_attempts_total
//	  # HELP ... TS 28.552 5.1.1.1 RM.RegReqNbr: registration attempts
//
// # CARDINALITY
//
// Failure causes are labelled, and labels are where a metrics system
// dies. Cause values are drawn from the 5GMM/5GSM cause registry — a
// bounded set — and anything unrecognised collapses to "other" rather
// than creating a new series. NEVER label by SUPI, GUTI, PEI, or any
// per-subscriber identifier: at 1M subscribers that is 1M series per
// metric and the scrape becomes the outage.
package pm

import (
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Buckets for procedure latency. Chosen against the SLOs this estate
// actually asserts — registration 1000 ms, PDU establishment 500 ms —
// with resolution either side so a p95 near the SLO is measurable
// rather than lost in a decade-wide bucket. The tail runs to 10 s
// because a stalled procedure is exactly what needs to be visible: the
// etcd OOM produced 3 s registrations, which a 1 s top bucket would
// have flattened into "+Inf" and hidden.
var ProcedureBuckets = []float64{
	.005, .01, .025, .05, .1, .25, .5, .75, 1, 1.5, 2, 3, 5, 10,
}

// knownCauses bounds the cause label. Unrecognised values become
// "other" so a peer sending garbage cannot mint unbounded series.
var knownCauses = map[string]struct{}{}

var causeMu sync.RWMutex

// RegisterCauses declares the cause values an NF may emit. Call once at
// startup with the NF's cause registry; anything else collapses to
// "other".
func RegisterCauses(causes ...string) {
	causeMu.Lock()
	defer causeMu.Unlock()
	for _, c := range causes {
		knownCauses[c] = struct{}{}
	}
}

func normaliseCause(c string) string {
	if c == "" {
		return "unspecified"
	}
	causeMu.RLock()
	_, ok := knownCauses[c]
	causeMu.RUnlock()
	if ok {
		return c
	}
	// Numeric 5GMM/5GSM causes are inherently bounded (0-255), so they
	// are safe to keep even when not pre-declared -- and far more useful
	// than "other" when diagnosing a reject storm.
	if n, err := strconv.Atoi(c); err == nil && n >= 0 && n <= 255 {
		return c
	}
	return "other"
}

// Procedure is one 3GPP procedure's measurement family: attempts,
// successes, failures by cause, and a latency histogram.
//
// The four move together on purpose. A success counter alone cannot
// distinguish "nothing is arriving" from "everything is failing", and a
// latency histogram alone cannot tell you what fraction completed —
// both were needed to read the etcd stall correctly.
type Procedure struct {
	attempts prometheus.Counter
	success  prometheus.Counter
	failures *prometheus.CounterVec
	duration prometheus.Histogram
}

// NewProcedure builds and registers a procedure family.
//
//	nf     "amf"                     — the emitting NF
//	proc   "registration"            — snake_case procedure name
//	ts     "5.1.1.1 RM.RegReqNbr"    — TS 28.552 clause and counter name
func NewProcedure(reg prometheus.Registerer, nf, proc, ts string) *Procedure {
	base := "mmt_" + nf + "_" + proc
	p := &Procedure{
		attempts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: base + "_attempts_total",
			Help: "TS 28.552 " + ts + ": " + proc + " attempts",
		}),
		success: prometheus.NewCounter(prometheus.CounterOpts{
			Name: base + "_success_total",
			Help: "TS 28.552 " + ts + ": " + proc + " successes",
		}),
		failures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: base + "_failures_total",
			Help: "TS 28.552 " + ts + ": " + proc + " failures by cause",
		}, []string{"cause"}),
		duration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    base + "_duration_seconds",
			Help:    "TS 28.552 " + ts + ": " + proc + " end-to-end latency",
			Buckets: ProcedureBuckets,
		}),
	}
	reg.MustRegister(p.attempts, p.success, p.failures, p.duration)
	return p
}

// Attempt records a procedure start. Returns a function to call on
// completion with the outcome, so the caller cannot forget the latency
// observation or record it against the wrong clock:
//
//	done := pm.Registration.Attempt()
//	...
//	done(err)          // nil = success
func (p *Procedure) Attempt() func(cause string) {
	if p == nil {
		return func(string) {}
	}
	p.attempts.Inc()
	start := time.Now()
	var once sync.Once
	return func(cause string) {
		once.Do(func() {
			p.duration.Observe(time.Since(start).Seconds())
			if cause == "" {
				p.success.Inc()
				return
			}
			p.failures.WithLabelValues(normaliseCause(cause)).Inc()
		})
	}
}

// Succeeded / Failed record an outcome when the caller already has the
// duration (e.g. a procedure spanning several goroutines).
func (p *Procedure) Succeeded(d time.Duration) {
	if p == nil {
		return
	}
	p.attempts.Inc()
	p.success.Inc()
	p.duration.Observe(d.Seconds())
}

func (p *Procedure) Failed(d time.Duration, cause string) {
	if p == nil {
		return
	}
	p.attempts.Inc()
	p.failures.WithLabelValues(normaliseCause(cause)).Inc()
	p.duration.Observe(d.Seconds())
}

// Population is a level measurement — registered subscribers, active
// PDU sessions. TS 28.552 defines these as mean/max over a granularity
// period; a Prometheus gauge gives the raw level and lets the PM
// consumer do the averaging, which is both simpler and more honest than
// pre-averaging in the NF.
type Population struct {
	gauge prometheus.Gauge
}

func NewPopulation(reg prometheus.Registerer, nf, name, ts string) *Population {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "mmt_" + nf + "_" + name,
		Help: "TS 28.552 " + ts + ": " + name,
	})
	reg.MustRegister(g)
	return &Population{gauge: g}
}

func (p *Population) Set(n float64) {
	if p != nil {
		p.gauge.Set(n)
	}
}

func (p *Population) Inc() {
	if p != nil {
		p.gauge.Inc()
	}
}

func (p *Population) Dec() {
	if p != nil {
		p.gauge.Dec()
	}
}
