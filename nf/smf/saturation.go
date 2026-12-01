// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// saturation.go — the SMF's saturation sources.
//
// # WHY THE SMF NEEDS ITS OWN
//
// The 10k-cp rung found PDU establishment plateauing at ~52/s
// aggregate while every SMF sat at ~30 millicores. Registration on the
// same core cleared 600/s. The AMF's saturation surface said "not me"
// (0.21, binding gmm-latency) — and that was the whole story it could
// tell, because the SMF had no surface at all. The plateau's binding
// resource was in the SMF or beyond it, and there was no label to
// name it. This file is that label.
//
// The candidate serialisers, each now a source:
//
//   - the five outbound SBI pools (Namf/Nudm/Npcf/Nchf/Nnsacf) — each
//     shipped with Go's default 2-idle-conn transport, the AMF→UDSF
//     defect repeated; now built through saturation.NewSBITransport
//   - IPAM: a lowest-free anti-join over the whole pool per Allocate,
//     with every replica racing for the same index (Postgres-side wait,
//     CPU-invisible)
//   - the pgx pool: PG_MAX_CONNS defaults to 10 per replica and every
//     CreateSMContext holds one across IPAM + context persistence
//   - the PFCP outstanding window toward each UPF anchor
//   - Nsmf dispatch depth + tail latency, the SMF's own leading indicator
package smf

import (
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/ipam"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// smfGoroutineCeiling mirrors the AMF's: Go dies at 10,000 OS threads;
// 8,000 leaves room to watch it approach.
var smfGoroutineCeiling = config.OperatorInt("SMF_GOROUTINE_CEILING")

// smContextLatencySLO is the internal budget for one Nsmf_PDUSession
// procedure end to end (IPAM + PFCP + PCF + N1N2 transfer). Not a 3GPP
// figure — T3580 (16 s) is the UE's patience. 250 ms leaves the tail
// somewhere to degrade before the UE gives up, and matches the AMF's
// gmm-latency SLO so the two surfaces read on the same scale.
var smContextLatencySLO = config.OperatorDuration("SMF_CONTEXT_LATENCY_SLO")

// ipamLatencySLO is the budget for one Allocate. Sub-SLO at rest is
// ~5 ms; a p99 approaching this means the anti-join or the row-lock
// convoy has become the SMF's clock.
var ipamLatencySLO = config.OperatorDuration("SMF_IPAM_LATENCY_SLO")

// poolSource is anything with a Pool() accessor — the SBI clients.
type poolSource interface {
	Pool() *saturation.PoolSource
}

// smfSaturation bundles the SMF's sources.
type smfSaturation struct {
	reg *saturation.Registry

	// dispatch counts Nsmf procedures in flight; latency is their tail.
	dispatch *saturation.ConcurrencySource
	latency  *saturation.LatencySource

	// ipamInFlight / ipamLatency bracket every Allocate across every
	// anchor's allocator (package-level observer in internal/ipam).
	ipamInFlight *saturation.ConcurrencySource
	ipamLatency  *saturation.LatencySource
}

func newSMFSaturation() *smfSaturation {
	s := &smfSaturation{
		reg:          saturation.New("smf"),
		dispatch:     saturation.NewConcurrencySource("nsmf-dispatch", "procedures", 0),
		latency:      saturation.NewLatencySource("smcontext-latency", smContextLatencySLO, 0.99, 512),
		ipamInFlight: saturation.NewConcurrencySource("ipam-inflight", "allocations", 0),
		ipamLatency:  saturation.NewLatencySource("ipam-latency", ipamLatencySLO, 0.99, 512),
	}
	s.reg.Add(s.dispatch)
	s.reg.Add(s.latency)
	s.reg.Add(s.ipamInFlight)
	s.reg.Add(s.ipamLatency)
	// Process-wide: goroutines, heap against GOMEMLIMIT, and the CPU
	// the collector takes to hold that heap. Memory is the one
	// resource whose exhaustion is not gradual — the container is
	// OOM-killed, and the restart reads as a fault rather than as a
	// capacity finding unless something watched the approach.
	saturation.AddProcessSources(s.reg, smfGoroutineCeiling)

	// One registration covers the legacy allocator and every fleet
	// anchor's allocator.
	ipam.SetObserver(func() func() {
		start := time.Now()
		end := s.ipamInFlight.Begin()
		return func() {
			end()
			s.ipamLatency.ObserveSince(start)
		}
	})
	return s
}

// addSBIPool registers an outbound SBI client's pool. The client may
// be nil (optional NFs — CHF, UDM) and its Pool() is nil before Start,
// so the closure tolerates both rather than ordering the wiring.
func (s *smfSaturation) addSBIPool(name string, c poolSource) {
	s.reg.AddFunc(name, func() saturation.Sample {
		if c != nil {
			if p := c.Pool(); p != nil {
				return p.Sample()
			}
		}
		return saturation.Sample{Unit: "requests"}
	})
}

// addPFCPWindow registers one N4 client's outstanding-request depth.
// Unbounded (the client pipelines with a pending map); depth is what
// matters — a UPF that stops answering shows up here first.
func (s *smfSaturation) addPFCPWindow(name string, pending func() int) {
	s.reg.Add(saturation.NewQueueSource(name, pending, 0))
}

// addPGPool registers the pgx pool as a bounded resource: acquired
// connections against MaxConns. pgxpool exposes no live waiter count,
// so this cannot show queueing directly — but 100 % utilisation with
// ipam-latency climbing IS the queue, read from the other side.
// addPGPool registers the Postgres pool.
//
// It delegates to db.SaturationSource rather than sampling pgxpool
// here, because the local version reported utilisation ONLY. Acquired
// vs MaxConns pins after the pool is already the bottleneck; pgxpool's
// EmptyAcquireCount — acquisitions that had to wait — rises while
// utilisation still looks fine, and it was missing. That is the same
// omission the SBI pool had before the 10k rung, in the same NF.
func (s *smfSaturation) addPGPool(name string, p *db.Pool) {
	s.reg.Add(db.NewSaturationSource(name, p))
}
