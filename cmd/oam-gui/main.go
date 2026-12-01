// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Command oam-gui serves the local OAM console (a Bootstrap SPA over the
// NF block model). Single self-contained binary — static assets embedded.
//
// By default it serves the seeded sample model (works offline). Set
// OAM_GUI_LIVE=1 to poll each NF's /readyz + /metrics and fold live
// status / KPIs / alarms into the model.
//
//	go run ./cmd/oam-gui                       # sample model, :8088
//	OAM_GUI_LIVE=1 go run ./cmd/oam-gui        # live scrape of the fleet
//	OAM_GUI_LIVE=1 OAM_GUI_TARGET_DOMAIN=mmt-5gc.svc \
//	  OAM_GUI_TARGET_AMF=localhost oam-gui     # per-NF host override
//
// Env:
//
//	OAM_GUI_ADDR             listen addr           (default :8088)
//	OAM_GUI_LIVE             1/true → enable poll   (default off)
//	OAM_GUI_TARGET_SCHEME    http|https             (default http)
//	OAM_GUI_TARGET_DOMAIN    service domain         (default mmt-5gc.svc)
//	OAM_GUI_PROBE_PORT       /readyz port           (default 8081)
//	OAM_GUI_METRICS_PORT     /metrics port          (default 9090)
//	OAM_GUI_POLL_SECONDS     scrape period          (default 15)
//	OAM_GUI_TARGET_<ID>      host override for NF id (e.g. _AMF=localhost)
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/oam/gui"
)

func main() {
	addr := envOr("OAM_GUI_ADDR", ":8088")
	srv := gui.New()

	if truthy(os.Getenv("OAM_GUI_LIVE")) {
		cfg := gui.PollConfig{
			Scheme:      envOr("OAM_GUI_TARGET_SCHEME", "http"),
			Domain:      envOr("OAM_GUI_TARGET_DOMAIN", "mmt-5gc.svc"),
			ProbePort:   envOr("OAM_GUI_PROBE_PORT", "8081"),
			MetricsPort: envOr("OAM_GUI_METRICS_PORT", "9090"),
			Interval:    time.Duration(intOr("OAM_GUI_POLL_SECONDS", 15)) * time.Second,
			Overrides:   targetOverrides(),
		}
		poller := gui.NewPoller(srv, cfg)
		srv.SetPoller(poller)
		go poller.Run(context.Background())
		log.Printf("oam-gui: LIVE mode — polling NF /readyz(:%s) + /metrics(:%s) on .%s every %ds",
			cfg.ProbePort, cfg.MetricsPort, cfg.Domain, intOr("OAM_GUI_POLL_SECONDS", 15))
	} else {
		log.Printf("oam-gui: sample model (set OAM_GUI_LIVE=1 to scrape the live fleet)")
	}

	log.Printf("oam-gui: OAM console on http://localhost%s", addr)
	if err := http.ListenAndServe(addr, srv.Router()); err != nil {
		log.Fatalf("oam-gui: %v", err)
	}
}

// targetOverrides collects OAM_GUI_TARGET_<ID>=host into id→host.
func targetOverrides() map[string]string {
	m := map[string]string{}
	const p = "OAM_GUI_TARGET_"
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(k, p) {
			continue
		}
		id := strings.ToLower(strings.TrimPrefix(k, p))
		if id == "scheme" || id == "domain" { // handled separately
			continue
		}
		m[id] = v
	}
	return m
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func intOr(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return d
}
func truthy(s string) bool {
	switch strings.ToLower(s) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
