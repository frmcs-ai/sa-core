// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Command udr is the UDR NF binary.
//
// Env vars consumed:
//
//	PG_DSN                  (required) Postgres connection string
//	PG_{MAX,MIN}_CONNS / PG_{CONNECT,HEALTHCHECK}_*   see platform/db
//	UDR_SBI_ADDR            default ":8080"
//	UDR_PROBE_ADDR          default ":8081"
//	UDR_METRICS_ADDR        default ":9090"
//	LOG_{LEVEL,FORMAT,PII,PII_SALT}  see oam/logger
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/makemytechnology/mmt-studio-core/nf/udr"
	"github.com/makemytechnology/mmt-studio-core/platform/runtimelimits"
)

func main() {
	// Size the Go runtime from the CONTAINER, not the machine: GOMEMLIMIT
	// and GOMAXPROCS from the cgroup, before anything allocates or starts
	// a goroutine. An explicit env setting still wins. See
	// platform/runtimelimits — the manifests used to carry a hand-kept
	// GOMEMLIMIT that drifted from the overlay's memory limit.
	runtimelimits.Apply(slog.Default())
	app := udr.MustNewFromEnv()
	slog.Info("udr: starting",
		"sbi", app.SBIAddr(),
		"probe", app.ProbeAddr(),
		"metrics", app.MetricsAddr(),
	)
	if err := app.Run(context.Background()); err != nil {
		slog.Error("udr: run", "err", err)
		// EXIT NON-ZERO. A failed start used to fall through to a
		// plain return, so the container exited 0 and kubectl showed
		// "Completed" — indistinguishable from a clean shutdown, and
		// invisible to every alert that keys on a non-zero exit.
		// UDR/PCF/CHF each did this 2-3 times on the 2026-08-16
		// bring-up while Postgres was still coming up.
		slog.Info("udr: stopped")
		os.Exit(1)
	}
	slog.Info("udr: stopped")
}
