// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package naif

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/naif/internal/server"
	"github.com/makemytechnology/mmt-studio-core/nf/naif/internal/store"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/ai"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the NAIF binary's deployment configuration.
type Config struct {
	// UDSF is the platform/state client config (model registry + closed-
	// loop knowledge persistence via platform/ai).
	UDSF state.Config

	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	NRFEndpoint    string
	AdvertisedFQDN string
}

// ConfigFromEnv reads NAIF config:
//
//	UDSF_ENDPOINT            required — http(s):// base URL of the UDSF
//	UDSF_REQUEST_TIMEOUT     default 5s
//	UDSF_DIAL_TIMEOUT        default 3s
//	UDSF_IDLE_CONN_TIMEOUT   default 30s
//	NAIF_SBI_ADDR            default ":8080"
//	NAIF_PROBE_ADDR          default ":8081"
//	NAIF_METRICS_ADDR        default ":9090"
//	NAIF_NRF_ENDPOINT        optional — NRF base URL; empty skips registration
//	NAIF_ADVERTISED_FQDN     required when NRF registration is enabled
//	NAIF_INSTANCE_ID         optional — fixed NF instance UUID
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.UDSF.Endpoint = config.MustString("UDSF_ENDPOINT")
	cfg.UDSF.APIVersion = "v1"
	rt, err := config.Duration("UDSF_REQUEST_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.UDSF.RequestTimeout = rt
	dt, err := config.Duration("UDSF_DIAL_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.UDSF.DialTimeout = dt
	it, err := config.Duration("UDSF_IDLE_CONN_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.UDSF.IdleConnTimeout = it

	cfg.SBIAddr = config.String("NAIF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("NAIF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("NAIF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("NAIF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("NAIF_ADVERTISED_FQDN", "")
	if idStr := config.String("NAIF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("naif: invalid NAIF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started NAIF.
type App struct {
	mgr    *lifecycle.Manager
	id     uuid.UUID
	st     *state.Client
	sbi    *httpComponent
	probe  *httpComponent
	metric *httpComponent
}

// New constructs the App.
func New(cfg Config) (*App, error) {
	if cfg.NfInstanceId == uuid.Nil {
		cfg.NfInstanceId = uuid.New()
	}
	log := slog.Default()

	st, err := state.New(cfg.UDSF)
	if err != nil {
		return nil, fmt.Errorf("naif: state client: %w", err)
	}

	// The intelligence substrate: a UDSF-backed model registry + a
	// stateless inference engine. Registry + closed-loop knowledge live
	// in UDSF (realm=naif) so the AI plane is as fungible as any NF.
	registry := ai.NewRegistry(store.New(st))
	engine := ai.DeterministicEngine{}
	handlers := server.New(registry, engine, log)

	healthReg := health.New()
	healthReg.RegisterDependency("udsf", st.Check)

	metricsReg := metrics.New()

	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Saturation. The generic per-NF surface: SBI in-flight and
	// server-side tail, goroutines, heap against GOMEMLIMIT, and what
	// the collector costs. Mounted on the SBI router ONLY — brackets
	// on the probe router would count /saturation scrapes as load
	// against the gauge being read. See
	// platform/observability/saturation/nf.go.
	sat := saturation.NewNF("naif", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/nnaif-ai/v1", server.Router(handlers))
	sbi, err := newHTTPComponent("sbi", cfg.SBIAddr, sbiRouter, log)
	if err != nil {
		return nil, err
	}

	probeRouter := chi.NewRouter()
	probeRouter.Method("GET", "/healthz", health.LiveHandler())
	probeRouter.Method("GET", "/readyz", healthReg.ReadyHandler())
	probeRouter.Method("GET", "/saturation", sat.Handler())
	probeRouter.Mount("/debug/log", logger.DebugHandler())
	probe, err := newHTTPComponent("probe", cfg.ProbeAddr, probeRouter, log)
	if err != nil {
		return nil, err
	}

	metricsRouter := chi.NewRouter()
	metricsRouter.Method("GET", "/metrics", metricsReg.Handler())
	metric, err := newHTTPComponent("metrics", cfg.MetricsAddr, metricsRouter, log)
	if err != nil {
		return nil, err
	}

	// Forward-looking NF type "NAIF" (no frozen 3GPP nfType exists yet).
	nrfReg, err := nrfreg.QuickRegistrar(cfg.NRFEndpoint, cfg.NfInstanceId,
		"NAIF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "nnaif-ai-0",
			ServiceName:       "nnaif-ai",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("naif: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	mgr.Register(st)
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{mgr: mgr, id: cfg.NfInstanceId, st: st, sbi: sbi, probe: probe, metric: metric}, nil
}

func (a *App) SBIAddr() string               { return a.sbi.Addr() }
func (a *App) ProbeAddr() string             { return a.probe.Addr() }
func (a *App) MetricsAddr() string           { return a.metric.Addr() }
func (a *App) NfInstanceId() uuid.UUID       { return a.id }
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithDeps is a composition helper (direct UDSF endpoint, no NRF).
func NewWithDeps(udsfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		UDSF: state.Config{
			Endpoint:        udsfEndpoint,
			APIVersion:      "v1",
			RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		},
		SBIAddr:     sbiAddr,
		ProbeAddr:   probeAddr,
		MetricsAddr: metricsAddr,
	})
}

// MustNewFromEnv is the cmd/naif entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("naif"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("naif: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("naif: build app: %w", err))
	}
	return app
}
