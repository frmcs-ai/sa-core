// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// saturation.go — the UPF's control-plane saturation sources.
//
// The UPF's DATA plane is measured in Mpps and is not this file's
// concern. This is about the PFCP side — the part that establishes
// sessions — because the 10k-cp rung's PDU-establishment plateau
// could sit here as easily as in the SMF, and until now neither could
// say. Sources:
//
//   - session-table: live sessions against UPF_MAX_SESSIONS. Bounded,
//     and the ceiling that turned the old 10k rung's PDU shortfall
//     into a mystery (8192 slots, 10,000 sessions).
//   - session-commit: in-flight CommitSession calls + their tail
//     latency. Commit is the single cgo round trip per session that
//     inserts into the C table; if the C side serialises (a lock, or
//     an EXT_TABLE probe chain growing as the table fills) it shows
//     up here as latency with no CPU signal.
//   - goroutines against the runtime ceiling.
package upf

import (
	"sync/atomic"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// dataplaneCounter reports the C dataplane's live session count.
//
// Set by cmd/upf when it installs the bridge hook; nil in Manager mode
// and in tests, where the Go session map is the real table. See the
// session-table source for why this indirection exists rather than
// Manager.SessionCount simply being correct: the Manager and the hook
// are two different session tables, and which one holds the sessions
// depends on which path cmd/upf wired.
var dataplaneCounter atomic.Pointer[func() uint32]

// SetDataplaneSessionCounter installs the C-side session count (nil
// removes it, restoring the Go-map fallback).
func SetDataplaneSessionCounter(f func() uint32) {
	if f == nil {
		dataplaneCounter.Store(nil)
		return
	}
	dataplaneCounter.Store(&f)
}

var upfGoroutineCeiling = config.OperatorInt("UPF_GOROUTINE_CEILING")

// commitLatencySLO: a session commit is one cgo call and a hash
// insert — sub-millisecond at rest. 20 ms p99 means the C side has
// started queueing (or the process is being descheduled), well before
// the SMF's PFCP T1 (typically 3 s) would notice.
var commitLatencySLO = config.OperatorDuration("UPF_COMMIT_LATENCY_SLO")

// Saturation is the UPF's registry plus the sources cmd/upf hands out.
type Saturation struct {
	Reg *saturation.Registry

	commitInFlight *saturation.ConcurrencySource
	commitLatency  *saturation.LatencySource
}

// NewSaturation builds the registry for the given Manager (normally
// Default). It installs the CommitSession observer; call it once.
func NewSaturation(m *Manager) *Saturation {
	s := &Saturation{
		Reg:            saturation.New("upf"),
		commitInFlight: saturation.NewConcurrencySource("session-commit", "commits", 0),
		commitLatency: saturation.NewLatencySource("commit-latency", commitLatencySLO,
			config.OperatorFloat64("UPF_SATURATION_LATENCY_QUANTILE"),
			config.OperatorInt("UPF_SATURATION_SAMPLE_WINDOW")),
	}
	s.Reg.Add(s.commitInFlight)
	s.Reg.Add(s.commitLatency)
	// Process-wide: goroutines, heap against GOMEMLIMIT, and the CPU
	// the collector takes to hold that heap. Memory is the one
	// resource whose exhaustion is not gradual — the container is
	// OOM-killed, and the restart reads as a fault rather than as a
	// capacity finding unless something watched the approach.
	saturation.AddProcessSources(s.Reg, upfGoroutineCeiling)
	// Session table: Used = live sessions, Capacity = UPF_MAX_SESSIONS.
	// MaxSessions is 0 before Init, which the sample reports honestly
	// as unbounded until the dataplane is up.
	//
	// COUNT THE TABLE THAT HOLDS THE SESSIONS.
	//
	// Manager.SessionCount() is len(m.sessions) — a Go map that only the
	// Manager path writes. In pfcp-loop mode (cmd/upf's default) the
	// PFCP Handler drives a bridgeHook straight to the C dataplane and
	// never touches that map, so this gauge read 0 through a rung that
	// established seventy thousand sessions. A gauge stuck at zero is
	// worse than an absent one: it occupies the row that would otherwise
	// prompt someone to go and look, and it reports 0.0% while the table
	// it claims to describe fills.
	//
	// dataplaneCounter is installed by cmd/upf with the same dpdkBridge
	// the hook writes through, so this counts the C table via
	// upf_dp_session_count(). Unset (Manager mode, tests), we fall back
	// to the Go map, which is then the correct answer.
	s.Reg.AddFunc("session-table", func() saturation.Sample {
		used := float64(m.SessionCount())
		if c := dataplaneCounter.Load(); c != nil {
			used = float64((*c)())
		}
		return saturation.Sample{
			Used:     used,
			Capacity: float64(m.MaxSessions()),
			Unit:     "sessions",
		}
	})
	SetCommitObserver(func() func() {
		start := time.Now()
		end := s.commitInFlight.Begin()
		return func() {
			end()
			s.commitLatency.ObserveSince(start)
		}
	})
	return s
}
