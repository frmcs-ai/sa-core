// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PollConfig resolves each NF's management endpoints. The probe
// (/healthz, /readyz) and metrics (/metrics) are on separate ports in this
// core (defaults :8081 and :9090). A target's host defaults to
// "<id>.<Domain>"; per-NF Overrides replace the host (e.g. "localhost").
type PollConfig struct {
	Scheme      string            // http | https        (default http)
	Domain      string            // service domain       (default mmt-5gc.svc)
	ProbePort   string            // /readyz port         (default 8081)
	MetricsPort string            // /metrics port        (default 9090)
	Interval    time.Duration     // scrape period        (default 15s)
	Timeout     time.Duration     // per-request timeout  (default 3s)
	Overrides   map[string]string // id -> host override
}

func (c *PollConfig) defaults() {
	if c.Scheme == "" {
		c.Scheme = "http"
	}
	if c.Domain == "" {
		c.Domain = "mmt-5gc.svc"
	}
	if c.ProbePort == "" {
		c.ProbePort = "8081"
	}
	if c.MetricsPort == "" {
		c.MetricsPort = "9090"
	}
	if c.Interval <= 0 {
		c.Interval = 15 * time.Second
	}
	if c.Timeout <= 0 {
		c.Timeout = 3 * time.Second
	}
}

type target struct{ id, probe, metrics string }

// Poller scrapes each NF's /readyz + /metrics and folds the result into
// the Server's block model. Substrate blocks are skipped (no SBI probes).
type Poller struct {
	srv     *Server
	cfg     PollConfig
	client  *http.Client
	targets []target
}

// NewPoller resolves targets from the catalogue + config.
func NewPoller(srv *Server, cfg PollConfig) *Poller {
	cfg.defaults()
	p := &Poller{srv: srv, cfg: cfg, client: &http.Client{Timeout: cfg.Timeout}}
	for _, b := range srv.blocks {
		if b.Group == "Substrate" {
			continue
		}
		host := b.ID + "." + cfg.Domain
		if o, ok := cfg.Overrides[b.ID]; ok && o != "" {
			host = o
		}
		p.targets = append(p.targets, target{
			id:      b.ID,
			probe:   fmt.Sprintf("%s://%s:%s/readyz", cfg.Scheme, host, cfg.ProbePort),
			metrics: fmt.Sprintf("%s://%s:%s/metrics", cfg.Scheme, host, cfg.MetricsPort),
		})
	}
	return p
}

// Run polls immediately, then every Interval until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	p.PollOnce(ctx)
	t := time.NewTicker(p.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.PollOnce(ctx)
		}
	}
}

// PollOnce scrapes every target concurrently (bounded) and applies results.
func (p *Poller) PollOnce(ctx context.Context) {
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, t := range p.targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t target) {
			defer wg.Done()
			defer func() { <-sem }()
			status, live, kpis, alarms := p.scrape(ctx, t)
			p.srv.applyLive(t.id, status, live, kpis, alarms)
		}(t)
	}
	wg.Wait()
}

func (p *Poller) scrape(ctx context.Context, t target) (string, *LiveInfo, []KPI, []Alarm) {
	now := time.Now().UTC().Format(time.RFC3339)
	live := &LiveInfo{Source: "live", At: now, Probe: t.probe, Metrics: t.metrics}

	// --- /readyz → status + readiness alarms ---
	ok, checks, err := p.readyz(ctx, t.probe)
	if err != nil {
		live.OK = false
		live.Detail = "probe unreachable: " + err.Error()
		return "down", live, []KPI{}, []Alarm{
			al(t.id+"-live-probe", "critical", "NF unreachable", "No response from "+t.probe, now),
		}
	}
	live.OK = true
	status := "up"
	var alarms []Alarm
	for _, c := range checks {
		if !c.OK {
			status = "degraded"
			alarms = append(alarms, al(t.id+"-live-"+c.Name, "major",
				"Readiness check failed: "+c.Name, orDash(c.Detail), now))
		}
	}
	if !ok && status == "up" {
		status = "degraded"
	}

	// --- /metrics → live KPIs (best-effort; keeps status even if this fails) ---
	kpis, mErr := p.metrics(ctx, t.metrics)
	if mErr != nil {
		live.Detail = "metrics unreachable: " + mErr.Error()
		kpis = []KPI{}
	}
	if alarms == nil {
		alarms = []Alarm{}
	}
	return status, live, kpis, alarms
}

type readyStatus struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func (p *Poller) readyz(ctx context.Context, url string) (bool, []readyStatus, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := p.client.Do(req)
	if err != nil {
		return false, nil, err
	}
	defer resp.Body.Close()
	var body struct {
		OK     bool          `json:"ok"`
		Checks []readyStatus `json:"checks"`
	}
	// 200 or 503 both carry the JSON body.
	if e := json.NewDecoder(resp.Body).Decode(&body); e != nil {
		// A 200 with a non-JSON body (e.g. bare /healthz) still means "up".
		return resp.StatusCode == http.StatusOK, nil, nil
	}
	return body.OK, body.Checks, nil
}

// liveMetric maps a Prometheus series to a friendly KPI card.
type liveMetric struct {
	prom string
	name string
	unit string
	conv func(float64) string
}

var liveMetrics = []liveMetric{
	{"process_resident_memory_bytes", "Resident memory", "MiB", mib},
	{"go_memstats_heap_inuse_bytes", "Heap in-use", "MiB", mib},
	{"go_goroutines", "Goroutines", "", intv},
	{"process_open_fds", "Open FDs", "", intv},
	{"process_cpu_seconds_total", "CPU time", "s", oneDP},
	{"promhttp_metric_handler_requests_total", "Scrapes", "", intv},
}

func (p *Poller) metrics(ctx context.Context, url string) ([]KPI, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	sums := map[string]float64{}
	var startTime float64
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		name, val, ok := parseSample(sc.Text())
		if !ok {
			continue
		}
		if name == "process_start_time_seconds" {
			startTime = val
			continue
		}
		sums[name] += val // sum across label sets
	}
	var kpis []KPI
	for _, m := range liveMetrics {
		if v, ok := sums[m.prom]; ok {
			kpis = append(kpis, kpi(m.name, m.conv(v), m.unit, ""))
		}
	}
	if startTime > 0 {
		kpis = append(kpis, kpi("Uptime", dur(time.Since(time.Unix(int64(startTime), 0))), "", ""))
	}
	// Any NF-specific fivegc_* gauges/counters.
	var extra []string
	for n := range sums {
		if strings.HasPrefix(n, "fivegc_") {
			extra = append(extra, n)
		}
	}
	sort.Strings(extra)
	for _, n := range extra {
		kpis = append(kpis, kpi(strings.TrimPrefix(n, "fivegc_"), oneDP(sums[n]), "", "5GC"))
	}
	if kpis == nil {
		kpis = []KPI{}
	}
	return kpis, nil
}

// parseSample extracts (name, value) from one Prometheus exposition line.
// Skips comments and blanks; strips any {labels}; sums are done by caller.
func parseSample(line string) (string, float64, bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", 0, false
	}
	name := line
	if i := strings.IndexAny(line, "{ "); i >= 0 {
		name = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", 0, false
	}
	v, err := strconv.ParseFloat(fields[len(fields)-1], 64)
	if err != nil {
		return "", 0, false
	}
	return name, v, true
}

func mib(v float64) string   { return oneDP(v / (1024 * 1024)) }
func oneDP(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }
func intv(v float64) string  { return strconv.FormatInt(int64(v), 10) }
func dur(d time.Duration) string {
	d = d.Round(time.Minute)
	h := d / time.Hour
	m := (d % time.Hour) / time.Minute
	if h > 0 {
		return fmt.Sprintf("%dh%dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
