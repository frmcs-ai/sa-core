// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/makemytechnology/mmt-studio-core/platform/observability/pm"
)

// SessionPM is the SMF's TS 28.552 PDU-session measurement set.
//
// # WHY THIS EXISTS
//
// On the 2026-08-25 1M rung the PDU phase stopped dead at 65,530
// sessions and the SMF logged NOTHING — not an error, not a warning.
// Establishing what the PDU rate even was meant reading UPF session
// tables over /saturation and scraping the tester's own phase output,
// because the SMF exposed only saturation gauges: how full it is, never
// what it DID. The actual cause (an exhausted UE IP pool) was found by
// counting rows in Postgres.
//
// A session that cannot get an address is a FAILED establishment with a
// cause, and that is a measurement — not something an operator should
// have to infer from a flat line on someone else's gauge.
type SessionPM struct {
	// Establish is Nsmf_PDUSession_CreateSMContext end to end: policy,
	// UPF selection, address allocation and the N4 Session Establishment
	// that anchors it. Latency spans all of it, which is what an SLA is
	// written against.
	Establish *pm.Procedure
	// Release is Nsmf_PDUSession_ReleaseSMContext.
	Release *pm.Procedure
	// Active is the live count of established PDU sessions. This is the
	// number whose flat line at 65,530 was the only visible symptom of
	// the pool exhaustion, and it took a Postgres query to see it.
	Active *pm.Population
	// Legs attributes establishment latency to a step. Without it the
	// only honest statement about a slow establishment is "somewhere in
	// CreateSMContext".
	Legs *EstablishLegs
	// DLDR accounts every Downlink Data Report by outcome. On the 1M
	// SR/paging rerun 500,000 N6 datagrams produced ~38,000 pages and
	// NOTHING counted where the other 92% died — the attribution took
	// two hours of rotated-log archaeology. One bounded-label counter
	// answers it instantly: received = unknown + stale + queued, and
	// queued = pushed + push_failed + shed.
	DLDR *prometheus.CounterVec
}

// dldrOutcomes is the bounded label set for DLDR accounting.
var dldrOutcomes = []string{
	"received", "unknown", "stale", "queued", "shed", "pushed", "push_failed",
}

func (p *SessionPM) dldr(outcome string) {
	if p == nil || p.DLDR == nil {
		return
	}
	p.DLDR.WithLabelValues(outcome).Inc()
}

// Nsmf cause values the SMF returns on a failed establishment
// (TS 29.502 §6.1.7.3 / TS 29.500 §5.2.7.2). Declared so the cause
// label stays bounded: at 1M sessions an unbounded label is 1M series
// and the scrape itself becomes the outage.
var sessionCauses = []string{
	causeBadParam, // MANDATORY_IE_INCORRECT
	causeNotFound, // CONTEXT_NOT_FOUND
	causeInternal, // INTERNAL_ERROR
	"INSUFFICIENT_RESOURCES",
	"INSUFFICIENT_RESOURCES_SLICE",
	"INSUFFICIENT_RESOURCES_SLICE_DNN",
	"IP_ADDRESS_ALLOCATION_FAILURE", // the 1M PDU-phase stall
	"DNN_DENIED",
	"DNN_NOT_SUPPORTED",
	"SUBSCRIPTION_DENIED",
	"PDUTYPE_DENIED",
	"SSC_DENIED",
	"N1_SM_ERROR",
	"UPF_NOT_RESPONDING",
	"NETWORK_FAILURE",
	"PDU_SESSION_ANCHOR_CHANGE",
}

// legBuckets span 1ms to 8s. The interesting range is NOT the fast
// path: establishment p50 was 710ms against a 250ms SLO with p90 at
// 3.5s, so buckets that stop at 1s would put every case worth
// explaining in +Inf.
var legBuckets = []float64{
	0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 4, 8,
}

// EstablishLegs times each step of CreateSMContext separately.
//
// # WHY
//
// Establishment latency was 710ms at p50 and 3,545ms at p90 while the
// legs we could measure summed to ~260ms: PCF 181ms, UDSF 55ms, IPAM
// 25ms, UPF N4 ~0. Roughly 700ms -- and at p90 nearly 3 SECONDS -- was
// unattributed, and every attempt to explain it was inference from
// whichever NF happened to be sampled.
//
// The aggregate smcontext-latency cannot answer "which leg", and the
// per-NF SLOs cannot either: an NF reports the time IT spent, not the
// time this handler spent waiting to reach it. Queueing for a
// connection, DNS, retry and backoff all land in the gap between the
// two, which is exactly where the missing 700ms has to be.
//
// One histogram per leg, same buckets, so they can be compared directly
// and summed against the total.
type EstablishLegs struct {
	Anchor prometheus.Observer // UPF selection (local, should be ~0)
	IPAM   prometheus.Observer // address allocation (Postgres)
	Policy prometheus.Observer // Npcf CreateSMPolicy
	N4     prometheus.Observer // PFCP session establishment on the UPF
	// Charging is Nchf_ConvergedCharging_Create, and it is on the
	// CRITICAL PATH of every establishment on a charged DNN.
	//
	// It went unmeasured through three rungs. At 400/s the legs below
	// summed to 200ms against a measured total of 958ms, and the 758ms
	// gap was the number that mattered: the SMF reported 100% success
	// while the TESTER saw 83.6%, because sessions the SMF completed
	// late had already timed out at the UE. An unmeasured leg on the
	// critical path is a leg that gets blamed on whatever IS measured --
	// in this case N4, which turned out to be 3.7ms.
	Charging prometheus.Observer
	Persist  prometheus.Observer // SM context to the UDSF
	// Index is the per-UPF session index write -- a SECOND UDSF round
	// trip after Persist, on the critical path because it happens
	// before the 201. Unmeasured alongside Charging, and the UDSF is
	// the busiest tier in the estate.
	Index prometheus.Observer
	Total prometheus.Observer // the whole handler, for reconciliation
}

func newEstablishLegs(reg prometheus.Registerer) *EstablishLegs {
	h := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "mmt_smf_establish_leg_seconds",
		Help:    "Time spent in each leg of CreateSMContext, by leg.",
		Buckets: legBuckets,
	}, []string{"leg"})
	reg.MustRegister(h)
	return &EstablishLegs{
		Anchor:   h.WithLabelValues("anchor"),
		IPAM:     h.WithLabelValues("ipam"),
		Policy:   h.WithLabelValues("policy"),
		N4:       h.WithLabelValues("n4"),
		Charging: h.WithLabelValues("charging"),
		Persist:  h.WithLabelValues("persist"),
		Index:    h.WithLabelValues("index"),
		Total:    h.WithLabelValues("total"),
	}
}

// legAt records the time since t0 on one leg. Deliberately a plain
// timestamp pair rather than a closure wrapper: the call sites have
// different return arities and restructuring them into closures would
// change control flow in the hottest handler in the SMF to buy nothing.
//
// Nil-safe at both levels so an SMF without PM keeps working.
func legAt(l *EstablishLegs, pick func(*EstablishLegs) prometheus.Observer, t0 time.Time) {
	if l == nil {
		return
	}
	if o := pick(l); o != nil {
		o.Observe(time.Since(t0).Seconds())
	}
}

// Selectors, so a call site reads legAt(legs, legIPAM, t0).
func legAnchor(l *EstablishLegs) prometheus.Observer   { return l.Anchor }
func legIPAM(l *EstablishLegs) prometheus.Observer     { return l.IPAM }
func legPolicy(l *EstablishLegs) prometheus.Observer   { return l.Policy }
func legN4(l *EstablishLegs) prometheus.Observer       { return l.N4 }
func legCharging(l *EstablishLegs) prometheus.Observer { return l.Charging }
func legIndex(l *EstablishLegs) prometheus.Observer    { return l.Index }
func legPersist(l *EstablishLegs) prometheus.Observer  { return l.Persist }
func legTotal(l *EstablishLegs) prometheus.Observer    { return l.Total }

// NewSessionPM builds and registers the SMF's session measurements.
func NewSessionPM(reg prometheus.Registerer) *SessionPM {
	pm.RegisterCauses(sessionCauses...)
	return &SessionPM{
		Establish: pm.NewProcedure(reg, "smf", "pdu_session_establishment",
			"5.3.1.1 SM.PduSessionCreationReq/Succ/Fail"),
		Release: pm.NewProcedure(reg, "smf", "pdu_session_release",
			"5.3.1.4 SM.PduSessionReleaseReq/Succ"),
		Active: pm.NewPopulation(reg, "smf", "active_pdu_sessions",
			"5.3.1.6 SM.SessionNbrMean"),
		Legs: newEstablishLegs(reg),
		DLDR: func() *prometheus.CounterVec {
			v := prometheus.NewCounterVec(prometheus.CounterOpts{
				Name: "mmt_smf_dldr_total",
				Help: "Downlink Data Reports by outcome (TS 29.244 §7.5.8.2): " +
					"received = unknown + stale + queued; queued = pushed + push_failed + shed.",
			}, []string{"outcome"})
			for _, o := range dldrOutcomes {
				v.WithLabelValues(o) // pre-register so absent series read 0, not missing
			}
			reg.MustRegister(v)
			return v
		}(),
	}
}

// SetPM attaches the measurement set. Every call site is nil-guarded, so
// an SMF without PM simply emits no session telemetry rather than
// panicking on the request path.
func (h *Handlers) SetPM(p *SessionPM) { h.pm = p }

// pmWriter captures the outcome of a request so the procedure can be
// observed at ONE place instead of at every return.
//
// PostSmContexts has fourteen exit points. Instrumenting each is how a
// counter ends up quietly missing the one path that matters — and the
// path that mattered here (address-allocation failure) is exactly the
// kind that gets forgotten. Wrapping the ResponseWriter means every
// possible exit is covered by construction, including a panic unwinding
// through the deferred call.
//
// It records the 3GPP cause rather than deriving one from the HTTP
// status, because writeProblem is the single failure funnel and already
// knows the real value.
type pmWriter struct {
	http.ResponseWriter
	status int
	cause  string
}

func (w *pmWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *pmWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK // implicit 200 on first write
	}
	return w.ResponseWriter.Write(b)
}

// outcome returns the cause to record: "" means success.
func (w *pmWriter) outcome() string {
	if w.status >= 200 && w.status < 300 {
		return ""
	}
	if w.cause != "" {
		return w.cause
	}
	// A non-2xx with no problem body: still a failure, and it must not
	// be silently counted as a success.
	if w.status == 0 {
		return causeInternal
	}
	return http.StatusText(w.status)
}

// observe wraps w and returns the replacement writer plus a function
// that records the outcome and moves the active-session level by delta
// on success (+1 establish, -1 release, 0 for procedures that do not
// change the level). Safe when p or lvl is nil.
//
// The level is adjusted from the SAME observation point as the
// procedure, so the gauge cannot drift from the counters: a session is
// counted active exactly when its establishment was counted successful.
func observe(p *pm.Procedure, lvl *pm.Population, delta float64, w http.ResponseWriter) (http.ResponseWriter, func()) {
	pw := &pmWriter{ResponseWriter: w}
	done := p.Attempt() // nil-safe; no-op closure when p is nil
	return pw, func() {
		cause := pw.outcome()
		done(cause)
		if cause != "" || delta == 0 {
			return
		}
		switch {
		case delta > 0:
			lvl.Inc()
		default:
			lvl.Dec()
		}
	}
}
