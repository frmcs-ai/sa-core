// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// nf.go — one call that gives any NF a complete saturation surface.
//
// # WHY A HELPER RATHER THAN A FILE PER NF
//
// The AMF, SMF, UPF and UDSF each hand-wrote a saturation.go, and each
// one is worth having: they instrument things only that NF knows about
// (the AMF's gmm budget, the SMF's IPAM and pgx pool, the UPF's PFCP
// window, the UDSF's Valkey pool). But the cost of that shape was that
// an NF with nothing bespoke to say ended up saying NOTHING — twenty-one
// of twenty-five served no /saturation at all, including the AUSF and
// UDM that sit on the critical path of every single registration.
//
// So the generic part is shared. NewNF gives an NF the four signals that
// are answerable without knowing what the NF does:
//
//	sbi-inflight   requests being served right now, the leading signal
//	sbi-latency    server-side tail against an SLO — what the CALLER
//	               waits on, measured on the side that can act on it
//	goroutines     the Go thread ceiling
//	heap / gc-cpu  memory, and what it costs to keep memory (process.go)
//
// sbi-latency is deliberately measured server-side even though the
// callers already have client-side SBI sources. The two differ by the
// network and by the caller's own queueing, and that difference is the
// finding: when the caller sees 200 ms and the server sees 5 ms, the
// queue is in the client pool, not in the NF. Instrumenting only one
// side makes those two cases indistinguishable, which is exactly the
// ambiguity that sent the AMF→UDSF pooling defect undiagnosed.
//
// An NF with something bespoke to add calls NewNF and then Add()s to
// the returned Registry — the two idioms compose, they do not compete.
package saturation

import (
	"net/http"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// nfGoroutineCeiling matches the per-NF constants the hand-written
// files chose: Go dies at 10,000 OS threads, 8,000 leaves room to watch
// the approach rather than to discover it in a crash log.
var nfGoroutineCeiling = config.OperatorInt("SATURATION_NF_GOROUTINE_CEILING")

// DefaultSBISLO is the per-request server-side budget for an NF with no
// stated one of its own. 100 ms is an order of magnitude below the
// 3GPP-derived procedure budgets the AMF tracks (registration 1 s, gmm
// 250 ms), which is the right relationship: several SBI calls happen
// inside one procedure, so any single one taking a tenth of the whole
// procedure's budget is already the procedure's problem.
var DefaultSBISLO = config.OperatorDuration("SATURATION_DEFAULT_SBI_SLO")

// NF is a ready-made saturation surface: a registry with the process
// and SBI-server sources already installed, plus the middleware that
// feeds the SBI ones.
type NF struct {
	Reg *Registry

	inFlight *ConcurrencySource
	latency  *LatencySource
}

// NewNF builds the surface. slo <= 0 uses DefaultSBISLO.
func NewNF(name string, slo time.Duration) *NF {
	if slo <= 0 {
		slo = DefaultSBISLO
	}
	n := &NF{
		Reg:      New(name),
		inFlight: NewConcurrencySource("sbi-inflight", "requests", 0),
		latency: NewLatencySource("sbi-latency", slo,
			config.OperatorFloat64("SATURATION_LATENCY_QUANTILE"),
			config.OperatorInt("SATURATION_LATENCY_SAMPLE_SIZE")),
	}
	n.Reg.Add(n.inFlight)
	n.Reg.Add(n.latency)
	AddProcessSources(n.Reg, nfGoroutineCeiling)
	return n
}

// Middleware brackets every SBI request. Mount it on the SBI router
// only — the probe router must stay uninstrumented, or scraping
// /saturation would register as load against the very gauge being read.
func (n *NF) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			end := n.inFlight.Begin()
			defer func() {
				end()
				n.latency.ObserveSince(start)
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// Handler serves the /saturation report.
func (n *NF) Handler() http.Handler { return Handler(n.Reg) }

// NewProcessNF is NewNF for an NF that serves no SBI: the N3IWF (NWu /
// IPsec) and the n2lb (SCTP) both terminate non-HTTP interfaces.
//
// They get the process sources and NOTHING else, deliberately. Handing
// them the SBI pair with no middleware to feed it would publish
// sbi-inflight=0 and sbi-latency=0 forever — a gauge that reads "idle"
// because nothing reports to it is worse than an absent one, since a
// binding label would then rank these NFs as the least loaded in the
// core no matter what they were doing.
func NewProcessNF(name string) *NF {
	n := &NF{Reg: New(name)}
	AddProcessSources(n.Reg, nfGoroutineCeiling)
	return n
}
