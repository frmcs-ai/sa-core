// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Command n3iwf is the N3IWF NF binary.
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf"
	"github.com/makemytechnology/mmt-studio-core/platform/runtimelimits"
)

func main() {
	// Size the Go runtime from the CONTAINER, not the machine: GOMEMLIMIT
	// and GOMAXPROCS from the cgroup, before anything allocates or starts
	// a goroutine. An explicit env setting still wins. See
	// platform/runtimelimits — the manifests used to carry a hand-kept
	// GOMEMLIMIT that drifted from the overlay's memory limit.
	runtimelimits.Apply(slog.Default())
	app := n3iwf.MustNewFromEnv()
	ike, nat, n3 := app.NWuAddrs()
	slog.Info("n3iwf: starting",
		"ike", ike,
		"nat_t", nat,
		"n3", n3,
		"probe", app.ProbeAddr(),
		"metrics", app.MetricsAddr(),
	)
	if err := app.Run(context.Background()); err != nil {
		slog.Error("n3iwf: run", "err", err)
		// EXIT NON-ZERO. A failed start used to fall through to a
		// plain return, so the container exited 0 and kubectl showed
		// "Completed" — indistinguishable from a clean shutdown, and
		// invisible to every alert that keys on a non-zero exit.
		// UDR/PCF/CHF each did this 2-3 times on the 2026-08-16
		// bring-up while Postgres was still coming up.
		slog.Info("n3iwf: stopped")
		os.Exit(1)
	}
	slog.Info("n3iwf: stopped")
}
