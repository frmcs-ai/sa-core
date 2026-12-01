// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
//go:build linux

package n2lb

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// App composes the N2 front door with its probe/metrics surface.
type App struct {
	srv       *Server
	probeAddr string
	log       *slog.Logger
}

// MustNewFromEnv builds the front door from environment config.
//
//	N2LB_BIND        comma-separated local addresses to bind. Listing
//	                 more than one multi-homes the gNB-facing association
//	                 (TS 38.412 §7). Default "0.0.0.0".
//	N2LB_PORT        N2 SCTP port          (default 38412)
//	N2LB_BACKENDS    required — comma-separated AMF host:port list
//	N2LB_BACKLOG     SCTP accept backlog   (default 4096)
//	N2LB_PROBE_INTERVAL backend health probe period (default 5s)
//	N2LB_PROBE_ADDR  HTTP probe/stats addr (default ":8081")
func MustNewFromEnv() *App {
	log := slog.Default()
	backends := ParseBackends(os.Getenv("N2LB_BACKENDS"))
	if len(backends) == 0 {
		log.Error("n2lb: N2LB_BACKENDS is required (comma-separated AMF host:port)")
		os.Exit(1)
	}
	cfg := Config{
		Binds:    ParseBackends(envStr("N2LB_BIND", "")),
		Port:     envInt("N2LB_PORT", 0),
		Backends: backends,
		Backlog:  envInt("N2LB_BACKLOG", 0),
		Probe:    envDur("N2LB_PROBE_INTERVAL", 0),
	}
	return &App{
		srv:       NewServer(cfg, log),
		probeAddr: envStr("N2LB_PROBE_ADDR", ""),
		log:       log,
	}
}

// Run serves the front door plus its probe endpoints until ctx ends.
func (a *App) Run(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	// Ready only when at least one AMF can actually take an association —
	// otherwise the LB would advertise an N2 endpoint that rejects.
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		for _, b := range a.srv.Pool().All() {
			if b.Healthy() {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ready"))
				return
			}
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("no healthy AMF backend"))
	})
	// The n2lb fronts SCTP, not SBI, so it publishes the process
	// sources only — see saturation.NewProcessNF. It still belongs in
	// the capture: an LB that exhausts goroutines or heap takes the
	// whole N2 front door down with it, and /stats counts associations,
	// not the resources that serve them.
	mux.Handle("/saturation", saturation.Handler(saturation.NewProcessNF("n2lb").Reg))
	mux.Handle("/debug/log/", http.StripPrefix("/debug/log", logger.DebugHandler()))
	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		acc, rej, rel := a.srv.Stats()
		type be struct {
			Addr    string `json:"addr"`
			Healthy bool   `json:"healthy"`
			Active  int64  `json:"active_associations"`
		}
		out := struct {
			Accepted int64 `json:"accepted"`
			Rejected int64 `json:"rejected"`
			Relaying int64 `json:"relaying"`
			Backends []be  `json:"backends"`
		}{Accepted: acc, Rejected: rej, Relaying: rel}
		for _, b := range a.srv.Pool().All() {
			out.Backends = append(out.Backends,
				be{Addr: b.Addr, Healthy: b.Healthy(), Active: b.Active()})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})

	hs := &http.Server{Addr: a.probeAddr, Handler: mux,
		ReadHeaderTimeout: config.OperatorDuration("HTTP_READ_HEADER_TIMEOUT")}
	go func() {
		if err := hs.ListenAndServe(); err != nil &&
			err != http.ErrServerClosed {
			a.log.Error("n2lb: probe server", "err", err)
		}
	}()
	go func() { <-ctx.Done(); _ = hs.Close() }()

	return a.srv.Run(ctx)
}

func envStr(k, def string) string {
	return strings.TrimSpace(config.String(k, def))
}

func envInt(k string, def int) int {
	value, err := config.Int(k, def)
	if err != nil {
		panic(err)
	}
	return value
}

func envDur(k string, def time.Duration) time.Duration {
	value, err := config.Duration(k, def)
	if err != nil {
		panic(err)
	}
	return value
}
