// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Component is a process-level long-lived dependency that can be Started
// and Stopped. Implementations must be safe for concurrent use after
// Start returns and before Stop is called.
type Component interface {
	// Name returns a short identifier used in log messages and shutdown
	// ordering. Must be unique within a Manager.
	Name() string
	// Start initializes the component. It MUST return quickly: any
	// background work belongs in a goroutine bound to ctx. If Start
	// returns an error, Stop will NOT be called for this component.
	Start(ctx context.Context) error
	// Stop drains in-flight work and releases resources. Must be
	// idempotent and must honour ctx — when ctx is canceled (shutdown
	// timeout exceeded), Stop should hurry to return.
	Stop(ctx context.Context) error
}

// Manager runs a set of Components for the lifetime of a process.
type Manager struct {
	mu              sync.Mutex
	components      []Component
	shutdownTimeout time.Duration
	logger          *slog.Logger
	signals         []os.Signal
	running         bool
	startRetryFor   time.Duration
	startRetryEvery time.Duration
}

// Option configures a Manager.
type Option func(*Manager)

// ShutdownTimeout sets the deadline for Stop to complete after a signal.
// Default 30s — long enough to drain real workloads, short enough to
// honour Kubernetes' default terminationGracePeriodSeconds (30s).
func ShutdownTimeout(d time.Duration) Option {
	return func(m *Manager) { m.shutdownTimeout = d }
}

// Logger replaces the default slog.Default() with a custom logger.
func Logger(l *slog.Logger) Option {
	return func(m *Manager) {
		if l != nil {
			m.logger = l
		}
	}
}

// Signals overrides the set of signals that trigger shutdown.
// Default is SIGTERM and SIGINT.
func Signals(sigs ...os.Signal) Option {
	return func(m *Manager) { m.signals = sigs }
}

// StartRetryFor bounds how long Run keeps retrying a component whose
// Start fails, before giving up and rolling back.
//
// Kubernetes orders nothing. An NF routinely starts before the Postgres
// or the peer NF it needs, and treating that as fatal turns an ordinary
// cold start, node replacement or DB failover into a crash loop — which
// is exactly what UDR, PCF and CHF did on the 2026-08-16 bring-up (2–3
// restarts each, every one "initial ping: dial error"), and what the
// SMF still does against a not-yet-registered AMF.
//
// A dependency that is not up YET is not a failure, it is a wait. This
// retries the failing component on a fixed short interval, logging each
// attempt so the wait is visible rather than silent. A genuinely broken
// config still fails — just StartRetryFor later.
//
// 0 disables retrying (fail on the first error).
func StartRetryFor(d time.Duration) Option {
	return func(m *Manager) { m.startRetryFor = d }
}

// StartRetryEvery sets the interval between start attempts.
func StartRetryEvery(d time.Duration) Option {
	return func(m *Manager) { m.startRetryEvery = d }
}

// Default retry window for a failing Start: comfortably longer than a
// Postgres failover or a peer NF's own boot, and short enough that a
// genuinely misconfigured NF still fails inside one CrashLoopBackOff
// cycle rather than looking hung.
var (
	DefaultStartRetryFor   = config.OperatorDuration("LIFECYCLE_START_RETRY_TIMEOUT")
	DefaultStartRetryEvery = config.OperatorDuration("LIFECYCLE_START_RETRY_INTERVAL")
)

// New constructs a Manager. Components are added with Register.
func New(opts ...Option) *Manager {
	m := &Manager{
		shutdownTimeout: config.OperatorDuration("PROCESS_SHUTDOWN_TIMEOUT"),
		logger:          slog.Default(),
		signals:         []os.Signal{syscall.SIGTERM, syscall.SIGINT},
		startRetryFor:   DefaultStartRetryFor,
		startRetryEvery: DefaultStartRetryEvery,
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Register appends a Component to the start-order list. Components are
// Started in the order Registered and Stopped in REVERSE order.
//
// Register panics if called after Run has been invoked, or if the
// component's Name collides with one already registered. Both are
// programming errors that should fail loudly.
func (m *Manager) Register(c Component) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		panic("lifecycle: Register after Run is forbidden")
	}
	for _, existing := range m.components {
		if existing.Name() == c.Name() {
			panic(fmt.Errorf("lifecycle: duplicate component name %q", c.Name()))
		}
	}
	m.components = append(m.components, c)
}

// Run starts all components in declared order, then blocks until ctx
// is canceled or one of the configured signals is received. On exit,
// Stops all started components in REVERSE order under a ShutdownTimeout
// deadline.
//
// Return value:
//   - nil if shutdown completed cleanly via signal or ctx cancel.
//   - A wrapped error if any Start failed (the already-started subset
//     was rolled back) or any Stop returned an error during shutdown.
func (m *Manager) Run(ctx context.Context) error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return errors.New("lifecycle: Run called twice")
	}
	m.running = true
	comps := append([]Component(nil), m.components...) // snapshot
	m.mu.Unlock()

	// Start phase: in declared order, with rollback on first failure.
	started := make([]Component, 0, len(comps))
	for _, c := range comps {
		m.logger.Info("lifecycle: starting", "component", c.Name())
		if err := m.startWithRetry(ctx, c); err != nil {
			m.logger.Error("lifecycle: start failed", "component", c.Name(), "err", err)
			// Roll back already-started components in reverse.
			rollbackErr := m.stopAll(reverse(started))
			if rollbackErr != nil {
				return fmt.Errorf("start %s: %w (and rollback: %v)", c.Name(), err, rollbackErr)
			}
			return fmt.Errorf("start %s: %w", c.Name(), err)
		}
		started = append(started, c)
	}

	// Block until signal or ctx done.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, m.signals...)
	defer signal.Stop(sigCh)

	select {
	case sig := <-sigCh:
		m.logger.Info("lifecycle: signal received, shutting down", "signal", sig.String())
	case <-ctx.Done():
		m.logger.Info("lifecycle: context canceled, shutting down", "err", ctx.Err())
	}

	// Stop phase: reverse order, with shutdown deadline.
	return m.stopAll(reverse(started))
}

// stopAll runs Stop on components in the given order under a deadline
// derived from m.shutdownTimeout. Continues past errors; returns the
// first encountered (annotated) so callers see a non-nil status if
// anything misbehaved.
func (m *Manager) stopAll(order []Component) error {
	stopCtx, cancel := context.WithTimeout(context.Background(), m.shutdownTimeout)
	defer cancel()

	var firstErr error
	for _, c := range order {
		m.logger.Info("lifecycle: stopping", "component", c.Name())
		if err := c.Stop(stopCtx); err != nil {
			m.logger.Error("lifecycle: stop failed", "component", c.Name(), "err", err)
			if firstErr == nil {
				firstErr = fmt.Errorf("stop %s: %w", c.Name(), err)
			}
		}
	}
	return firstErr
}

func reverse(in []Component) []Component {
	out := make([]Component, len(in))
	for i, c := range in {
		out[len(in)-1-i] = c
	}
	return out
}

// startWithRetry starts one component, retrying transient failures
// until startRetryFor elapses. Returns the LAST error.
//
// Deliberately not exponential: what is being waited for is another
// process finishing its own boot, which happens on a human timescale of
// seconds. A fixed short interval reaches ready sooner than a backoff
// that has already stretched to 30s by the time Postgres accepts.
func (m *Manager) startWithRetry(ctx context.Context, c Component) error {
	deadline := time.Now().Add(m.startRetryFor)
	for attempt := 1; ; attempt++ {
		err := c.Start(ctx)
		if err == nil {
			if attempt > 1 {
				m.logger.Info("lifecycle: started after waiting for a dependency",
					"component", c.Name(), "attempts", attempt)
			}
			return nil
		}
		if m.startRetryFor <= 0 || time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
		m.logger.Warn("lifecycle: start failed, retrying — dependency not ready yet",
			"component", c.Name(), "attempt", attempt,
			"retryIn", m.startRetryEvery.String(), "err", err)
		select {
		case <-time.After(m.startRetryEvery):
		case <-ctx.Done():
			return err
		}
	}
}
