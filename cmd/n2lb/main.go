// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Command n2lb is the N2 front door — an association-level SCTP load
// balancer fronting the AMF set. gNBs point at n2lb node addresses the
// way they would at a vendor SCTP appliance; n2lb terminates each
// association and relays NGAP to a consistently-hashed AMF backend,
// preserving stream ids and PPID=60 (TS 38.412 §7).
//
// Deployed as a DaemonSet with hostNetwork on dedicated nodes, so N2
// entry capacity scales by adding LB nodes — independently of how many
// AMF pods exist or where the scheduler places them. See nf/n2lb for
// the design rationale and the accepted source-IP tradeoff.
//
// Env vars: N2LB_BACKENDS (required), N2LB_BIND, N2LB_PORT,
// N2LB_BACKLOG, N2LB_PROBE_INTERVAL, N2LB_PROBE_ADDR.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/makemytechnology/mmt-studio-core/nf/n2lb"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/runtimelimits"
)

func main() {
	// Size the Go runtime from the CONTAINER, not the machine: GOMEMLIMIT
	// and GOMAXPROCS from the cgroup, before anything allocates or starts
	// a goroutine. An explicit env setting still wins. See
	// platform/runtimelimits — the manifests used to carry a hand-kept
	// GOMEMLIMIT that drifted from the overlay's memory limit.
	runtimelimits.Apply(slog.Default())
	logger.InitWithControl(logger.MustConfigFromEnv("n2lb"))
	ctx, stop := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	app := n2lb.MustNewFromEnv()
	if err := app.Run(ctx); err != nil {
		slog.Error("n2lb: run", "err", err)
		// EXIT NON-ZERO. A failed start used to fall through to a
		// plain return, so the container exited 0 and kubectl showed
		// "Completed" — indistinguishable from a clean shutdown, and
		// invisible to every alert that keys on a non-zero exit.
		// UDR/PCF/CHF each did this 2-3 times on the 2026-08-16
		// bring-up while Postgres was still coming up.
		slog.Info("n2lb: stopped")
		os.Exit(1)
	}
	slog.Info("n2lb: stopped")
}
