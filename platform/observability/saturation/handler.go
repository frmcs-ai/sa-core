// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// handler.go — the operator-facing view, mounted next to /healthz on
// the probe listener.
//
// Prometheus is for trends and alerts. This is for the person on the
// call at 03:00 who wants one answer — "what is binding, right now, on
// this pod" — without a dashboard, a query language, or a scrape delay.
package saturation

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Handler serves the registry's snapshot. Content negotiation is on
// the Accept header, defaulting to plain text: the common caller is
// `kubectl exec ... curl`, and JSON-by-default would mean piping to jq
// on a pod that does not have it.
func Handler(r *Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rep := r.Snapshot()
		if strings.Contains(req.Header.Get("Accept"), "application/json") ||
			req.URL.Query().Get("format") == "json" {
			w.Header().Set("Content-Type", "application/json")
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(rep.Text()))
	})
}

// Text renders the report for a terminal. Sources are already sorted
// worst-first by Snapshot, so the first row is the one that matters.
// num renders a source value without lying about small ones.
//
// The table used to print every figure with %.0f, which is right for
// connections and goroutines and WRONG for every fractional source: a
// latency of 0.043 s and a GC fraction of 0.073 rendered identically as
// "0", so a live AUSF displayed
//
//   - gc-cpu     0     0     0    29.3%
//
// — used 0, capacity 0, and 29.3% utilisation of it. The percentage was
// correct and the two columns it was computed from both read as zero,
// which makes the row look like a bug in the gauge rather than a
// reading. Anything under 10 keeps three decimals.
func num(v float64) string {
	if v != 0 && (v < 10 && v > -10) {
		return fmt.Sprintf("%.3f", v)
	}
	return fmt.Sprintf("%.0f", v)
}

func (r Report) Text() string {
	var b strings.Builder

	binding := r.Binding
	if binding == "" {
		binding = "none (no bounded resource registered)"
	}
	fmt.Fprintf(&b, "%s  saturation %.2f  [%s]  binding: %s\n",
		r.NF, r.Saturation, r.Level, binding)
	if r.TotalQueued > 0 {
		fmt.Fprintf(&b, "  %.0f units of work queued across all resources\n", r.TotalQueued)
	}
	b.WriteString("\n")

	fmt.Fprintf(&b, "  %-26s %10s %10s %10s %8s  %s\n",
		"RESOURCE", "USED", "CAPACITY", "QUEUED", "UTIL", "LEVEL")
	for _, s := range r.Sources {
		util := "     -"
		if s.Bounded {
			util = fmt.Sprintf("%6.1f%%", s.Utilization*100)
		}
		capacity := "unbounded"
		if s.Bounded {
			capacity = num(s.Capacity)
		}
		mark := " "
		if s.Name == r.Binding {
			mark = "*"
		}
		fmt.Fprintf(&b, "%s %-26s %10s %10s %10s %8s  %s\n",
			mark, s.Name, num(s.Used), capacity, num(s.Queued), util, s.Level)
	}
	if r.Binding != "" {
		b.WriteString("\n  * binding resource — this is what runs out first\n")
	}
	return b.String()
}
