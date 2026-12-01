// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package udsf

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"

	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/store"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// Config carries the UDSF binary's full deployment configuration.
type Config struct {
	Valkey      store.Config
	SBIAddr     string // public Nudsf endpoint (e.g. ":8080")
	ProbeAddr   string // /healthz + /readyz endpoint (e.g. ":8081")
	MetricsAddr string // Prometheus /metrics endpoint (e.g. ":9090")
}

// NewWithValkey is a composition helper for callers outside this
// package who cannot construct store.Config directly (it lives in an
// internal subpackage). It builds a UDSF App pointed at the given
// Valkey endpoint with default timeouts.
func NewWithValkey(valkeyEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		Valkey: store.Config{
			Endpoint:           valkeyEndpoint,
			DialTimeout:        config.OperatorDuration("VALKEY_DIAL_TIMEOUT"),
			ReadTimeout:        config.OperatorDuration("VALKEY_READ_TIMEOUT"),
			WriteTimeout:       config.OperatorDuration("VALKEY_WRITE_TIMEOUT"),
			MinReplicas:        0,
			ReplicaWaitTimeout: config.OperatorDuration("VALKEY_REPLICA_WAIT_TIMEOUT"),
		},
		SBIAddr:     sbiAddr,
		ProbeAddr:   probeAddr,
		MetricsAddr: metricsAddr,
	})
}

// ConfigFromEnv builds Config from the process environment.
//
//	UDSF_SBI_ADDR       default ":8080"
//	UDSF_PROBE_ADDR     default ":8081"
//	UDSF_METRICS_ADDR   default ":9090"
//	... plus the VALKEY_* env vars consumed by store.ConfigFromEnv.
func ConfigFromEnv() (Config, error) {
	var cfg Config
	v, err := store.ConfigFromEnv()
	if err != nil {
		return cfg, err
	}
	cfg.Valkey = v
	cfg.SBIAddr = config.String("UDSF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("UDSF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("UDSF_METRICS_ADDR", "")
	return cfg, nil
}

// App is a built-but-not-yet-running UDSF process. Tests use this to
// inspect the bound SBI port (`SBIAddr`) before driving traffic.
// main() uses Run for the standard signal-driven lifecycle.
type App struct {
	mgr    *lifecycle.Manager
	valkey *store.Valkey
	sbi    *httpComponent
	probe  *httpComponent
	metric *httpComponent
}

// New builds the App without starting it. Listeners are bound
// eagerly so ":0" callers can read the resolved port via SBIAddr /
// ProbeAddr / MetricsAddr before Run starts the components.
func New(cfg Config) (*App, error) {
	if cfg.SBIAddr == "" {
		return nil, fmt.Errorf("udsf: SBIAddr is required")
	}

	log := slog.Default()

	valkey, err := store.NewValkey(cfg.Valkey)
	if err != nil {
		return nil, fmt.Errorf("udsf: valkey: %w", err)
	}

	healthReg := health.New()
	healthReg.Register("valkey", valkey.Check)

	metricsReg := metrics.New()

	// SBI: the Nudsf surface itself.
	sbiHandlers := server.New(valkey, log)
	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	sbiRouter.Mount("/nudsf-dr/v1", server.Router(sbiHandlers))
	sbi, err := newHTTPComponent("sbi", cfg.SBIAddr, sbiRouter, log)
	if err != nil {
		return nil, err
	}

	// /healthz + /readyz on a separate port (so probes can hit the NF
	// even when SBI is slow or back-pressured).
	probeRouter := chi.NewRouter()
	probeRouter.Method("GET", "/healthz", health.LiveHandler())
	probeRouter.Method("GET", "/readyz", healthReg.ReadyHandler())
	probeRouter.Mount("/debug/log", logger.DebugHandler())
	// /saturation on the PROBE port, same as the AMF/SMF/UPF: the rung's
	// capture reads it while the SBI port is under load, which is
	// exactly when the answer matters. Until this existed the UDSF —
	// on the write path of every registration — could never appear in
	// a binding label. See saturation.go.
	sat := newUDSFSaturation(valkey)
	probeRouter.Method("GET", "/saturation", saturation.Handler(sat.reg))
	probe, err := newHTTPComponent("probe", cfg.ProbeAddr, probeRouter, log)
	if err != nil {
		return nil, err
	}

	// /metrics on its own port too — Prometheus convention.
	metricsRouter := chi.NewRouter()
	metricsRouter.Method("GET", "/metrics", metricsReg.Handler())
	metric, err := newHTTPComponent("metrics", cfg.MetricsAddr, metricsRouter, log)
	if err != nil {
		return nil, err
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	// Order matters — Stop runs in reverse, so SBI drains FIRST, then
	// probe/metrics, then Valkey closes its connections.
	mgr.Register(valkey)
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)

	return &App{
		mgr:    mgr,
		valkey: valkey,
		sbi:    sbi,
		probe:  probe,
		metric: metric,
	}, nil
}

// SBIAddr returns the resolved Nudsf endpoint (with port). Useful in
// tests that bind ":0" to get an ephemeral port.
func (a *App) SBIAddr() string { return a.sbi.Addr() }

// ProbeAddr returns the resolved /healthz+/readyz endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// Run starts every component and blocks until ctx is canceled or a
// shutdown signal is received. Returns nil on a clean shutdown.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// MustNewFromEnv is a convenience used by cmd/udsf/main.go. Loads
// config from env, builds the App, panics on any failure.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("udsf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("udsf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("udsf: build app: %w", err))
	}
	return app
}
