// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmlc

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/gmlc/internal/namf"
	"github.com/makemytechnology/mmt-studio-core/nf/gmlc/internal/nlmf"
	"github.com/makemytechnology/mmt-studio-core/nf/gmlc/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the GMLC binary's deployment configuration.
// ProvideLocation is stateless-by-construction; the optional UDSF is
// used only for deferred-location update subscriptions.
type Config struct {
	// UDSFEndpoint enables deferred-location subscriptions (empty ⇒ only
	// the ProvideLocation query is served).
	UDSFEndpoint string

	// AMFEndpoint routes ProvideLocation through the spec-shaped
	// Namf_Location ProvidePositioningInfo hop (TS 29.518 §5.5.2.2):
	// GMLC→AMF→LMF. Empty selects the direct GMLC→LMF path.
	AMFEndpoint string

	// LMFEndpoint routes ProvideLocation through Nlmf_Location
	// DetermineLocation. It is required when AMFEndpoint is empty; it is
	// not used as an implicit alternate route after an AMF failure.
	LMFEndpoint string

	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	NRFEndpoint    string
	AdvertisedFQDN string
}

// ConfigFromEnv reads GMLC config:
//
//	GMLC_SBI_ADDR         default ":8080"
//	GMLC_PROBE_ADDR       default ":8081"
//	GMLC_METRICS_ADDR     default ":9090"
//	UDSF_ENDPOINT         optional — enables deferred-location subscriptions
//	GMLC_AMF_ENDPOINT     optional — AMF base URL; routes via Namf_Location
//	GMLC_LMF_ENDPOINT     required when GMLC_AMF_ENDPOINT is empty
//	GMLC_NRF_ENDPOINT     optional — NRF base URL; empty skips registration
//	GMLC_ADVERTISED_FQDN  required when NRF registration is enabled
//	GMLC_INSTANCE_ID      optional — fixed NF instance UUID
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.UDSFEndpoint = config.String("UDSF_ENDPOINT", "")
	cfg.AMFEndpoint = config.String("GMLC_AMF_ENDPOINT", "")
	cfg.LMFEndpoint = config.String("GMLC_LMF_ENDPOINT", "")
	cfg.SBIAddr = config.String("GMLC_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("GMLC_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("GMLC_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("GMLC_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("GMLC_ADVERTISED_FQDN", "")
	if idStr := config.String("GMLC_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("gmlc: invalid GMLC_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started GMLC.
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

	// Optional UDSF for deferred-location subscriptions.
	var st *state.Client
	healthReg := health.New()
	if cfg.UDSFEndpoint != "" {
		var err error
		st, err = state.New(state.Config{
			Endpoint: cfg.UDSFEndpoint, APIVersion: "v1",
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"), DialTimeout: config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"), IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		})
		if err != nil {
			return nil, fmt.Errorf("gmlc: state client: %w", err)
		}
		healthReg.RegisterDependency("udsf", st.Check)
	} else {
		healthReg.Register("self", func(context.Context) error { return nil })
	}

	var stArg server.StateClient
	if st != nil {
		stArg = st
	}
	var amfArg server.AmfClient
	if cfg.AMFEndpoint != "" {
		amfCli, err := namf.New(namf.Config{Endpoint: cfg.AMFEndpoint, RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")})
		if err != nil {
			return nil, fmt.Errorf("gmlc: namf client: %w", err)
		}
		amfArg = amfCli
	}
	var lmfArg server.LmfClient
	if cfg.LMFEndpoint != "" {
		lmfCli, err := nlmf.New(nlmf.Config{Endpoint: cfg.LMFEndpoint, RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")})
		if err != nil {
			return nil, fmt.Errorf("gmlc: nlmf client: %w", err)
		}
		lmfArg = lmfCli
	}
	handlers := server.New(stArg, amfArg, lmfArg, log)

	metricsReg := metrics.New()

	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Saturation. The generic per-NF surface: SBI in-flight and
	// server-side tail, goroutines, heap against GOMEMLIMIT, and what
	// the collector costs. Mounted on the SBI router ONLY — brackets
	// on the probe router would count /saturation scrapes as load
	// against the gauge being read. See
	// platform/observability/saturation/nf.go.
	sat := saturation.NewNF("gmlc", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/ngmlc-loc/v1", server.Router(handlers))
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

	nrfReg, err := nrfreg.QuickRegistrar(cfg.NRFEndpoint, cfg.NfInstanceId,
		"GMLC", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "ngmlc-loc-0",
			ServiceName:       "ngmlc-loc",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("gmlc: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	if st != nil {
		mgr.Register(st)
	}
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

// NewWithDeps is a composition helper (ProvideLocation only, no NRF).
func NewWithDeps(sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{SBIAddr: sbiAddr, ProbeAddr: probeAddr, MetricsAddr: metricsAddr})
}

// NewWithDepsUDSF is NewWithDeps plus a UDSF endpoint, enabling the
// deferred-location update subscriptions.
func NewWithDepsUDSF(udsfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{UDSFEndpoint: udsfEndpoint, SBIAddr: sbiAddr, ProbeAddr: probeAddr, MetricsAddr: metricsAddr})
}

// NewWithDepsLMF is NewWithDeps plus an LMF endpoint — ProvideLocation
// routes through Nlmf_Location DetermineLocation.
func NewWithDepsLMF(lmfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{LMFEndpoint: lmfEndpoint, SBIAddr: sbiAddr, ProbeAddr: probeAddr, MetricsAddr: metricsAddr})
}

// NewWithDepsAMF is NewWithDeps plus an AMF endpoint — ProvideLocation
// routes through the Namf_Location ProvidePositioningInfo hop
// (TS 29.518 §5.5.2.2).
func NewWithDepsAMF(amfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{AMFEndpoint: amfEndpoint, SBIAddr: sbiAddr, ProbeAddr: probeAddr, MetricsAddr: metricsAddr})
}

// MustNewFromEnv is the cmd/gmlc entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("gmlc"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("gmlc: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("gmlc: build app: %w", err))
	}
	return app
}
