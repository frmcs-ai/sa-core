// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package startup provides a small retry helper for components whose
// Start probes a peer NF that may not be ready yet at first contact.
//
// In Kubernetes the seven NFs come up in parallel and the order in
// which their pods become reachable is non-deterministic — even when
// readiness probes pass, the peer-NF's SBI may briefly return
// connection-refused while the listener is binding. Without retry,
// every dependent NF fails-fast on first miss and lands in
// CrashLoopBackOff until the dependency is up, which is a slow,
// noisy way to reach the same steady state. With bounded retry the
// NFs converge in seconds without operator intervention.
package startup

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// RetryStart calls op repeatedly until it returns nil, ctx is canceled,
// or maxWait elapses. Between attempts it sleeps interval (or honors
// ctx, whichever fires first). The first successful attempt logs at
// INFO with the attempt count; transient failures log at WARN.
//
// op MUST be idempotent — it can be called many times.
func RetryStart(ctx context.Context, name string, op func(context.Context) error, interval, maxWait time.Duration, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = config.OperatorDuration("STARTUP_RETRY_INTERVAL")
	}
	if maxWait <= 0 {
		maxWait = config.OperatorDuration("STARTUP_RETRY_TIMEOUT")
	}
	deadline := time.Now().Add(maxWait)

	var lastErr error
	for attempt := 1; ; attempt++ {
		err := op(ctx)
		if err == nil {
			if attempt > 1 {
				logger.Info("startup: peer reachable",
					"component", name, "attempts", attempt)
			}
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return fmt.Errorf("startup %s: %w (after %d attempts)", name, ctx.Err(), attempt)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("startup %s: gave up after %d attempts in %s: %w",
				name, attempt, maxWait, lastErr)
		}
		logger.Warn("startup: peer not ready, retrying",
			"component", name, "attempt", attempt, "err", err.Error())
		select {
		case <-ctx.Done():
			return fmt.Errorf("startup %s: %w (after %d attempts)", name, ctx.Err(), attempt)
		case <-time.After(interval):
		}
	}
}
