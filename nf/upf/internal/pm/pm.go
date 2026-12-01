// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package pm is a minimal performance-counter shim for the ported
// UPF: it exposes Inc(name, delta) plus the UPF §7.5.8 report-type
// counter names the control plane references. Counters are surfaced
// via the process /metrics endpoint (Prometheus) rather than the
// private repo's oam/pm sink; the values are atomic and readable via
// Snapshot for the metrics handler.
package pm

import (
	"sync"
	"sync/atomic"
)

// UPF — §7.5.8 PFCP Session Report Request types (nf/upf/report.go).
const (
	UPFReportDLDR    = "UPF.ReportDLDR"    // §7.5.8.2 Downlink Data Report
	UPFReportUsage   = "UPF.ReportUsage"   // §7.5.8.3 Usage Report (URR)
	UPFReportErrInd  = "UPF.ReportErrInd"  // §7.5.8.4 Error Indication Report
	UPFReportTSC     = "UPF.ReportTSC"     // §7.5.8.5 TSC Management Information
	UPFReportSessRep = "UPF.ReportSessRep" // §7.5.8.6 generic Session Report
	UPFReportOther   = "UPF.ReportOther"   // unknown / unhandled type
)

var (
	mu       sync.RWMutex
	counters = map[string]*int64{}
)

func counter(name string) *int64 {
	mu.RLock()
	c := counters[name]
	mu.RUnlock()
	if c != nil {
		return c
	}
	mu.Lock()
	defer mu.Unlock()
	if c = counters[name]; c == nil {
		c = new(int64)
		counters[name] = c
	}
	return c
}

// Inc adds delta to the named counter.
func Inc(name string, delta int64) { atomic.AddInt64(counter(name), delta) }

// Snapshot returns a copy of all counters for a metrics handler.
func Snapshot() map[string]int64 {
	mu.RLock()
	defer mu.RUnlock()
	out := make(map[string]int64, len(counters))
	for k, v := range counters {
		out[k] = atomic.LoadInt64(v)
	}
	return out
}
