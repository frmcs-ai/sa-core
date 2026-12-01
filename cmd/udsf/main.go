// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Command udsf is the UDSF NF binary — the Phase-2 entrypoint per
// the implementation plan. Reads its config from env vars; composes
// the Valkey-backed Record store + the Nudsf HTTP server + the
// /healthz + /readyz + /metrics endpoints; runs them under
// platform/lifecycle until SIGTERM.
//
// Env vars consumed:
//
//	VALKEY_ENDPOINT         (required) host:port
//	VALKEY_{USERNAME,PASSWORD,DB,...}   see nf/udsf/internal/store
//	UDSF_SBI_ADDR           default ":8080"
//	UDSF_PROBE_ADDR         default ":8081"
//	UDSF_METRICS_ADDR       default ":9090"
//	LOG_LEVEL / LOG_FORMAT / LOG_PII / LOG_PII_SALT  see oam/logger
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/runtimelimits"
)

func main() {
	// Size the Go runtime from the CONTAINER, not the machine: GOMEMLIMIT
	// and GOMAXPROCS from the cgroup, before anything allocates or starts
	// a goroutine. An explicit env setting still wins. See
	// platform/runtimelimits — the manifests used to carry a hand-kept
	// GOMEMLIMIT that drifted from the overlay's memory limit.
	runtimelimits.Apply(slog.Default())
	app := udsf.MustNewFromEnv()
	slog.Info("udsf: starting",
		"sbi", app.SBIAddr(),
		"probe", app.ProbeAddr(),
		"metrics", app.MetricsAddr(),
	)
	if err := app.Run(context.Background()); err != nil {
		slog.Error("udsf: run", "err", err)
		// EXIT NON-ZERO. A failed start used to fall through to a
		// plain return, so the container exited 0 and kubectl showed
		// "Completed" — indistinguishable from a clean shutdown, and
		// invisible to every alert that keys on a non-zero exit.
		// UDR/PCF/CHF each did this 2-3 times on the 2026-08-16
		// bring-up while Postgres was still coming up.
		slog.Info("udsf: stopped")
		os.Exit(1)
	}
	slog.Info("udsf: stopped")
}
