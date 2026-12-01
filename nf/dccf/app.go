// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package dccf

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/dccf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the DCCF binary's deployment configuration.
type Config struct {
	// UDSF is the platform/state client config (analytics-subscription
	// persistence).
	UDSF state.Config

	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	NRFEndpoint    string
	AdvertisedFQDN string

	// MFAFEndpoint is the MFAF's SBI base URL. When set together with
	// MFAFTransRef, every ingested datum is also forwarded to the MFAF
	// for delivery to its configured consumers (TS 23.288 §5A.3.2 —
	// data delivery via a messaging framework). Empty keeps the
	// DCCF-only delivery path.
	MFAFEndpoint string
	// MFAFTransRef names the Nmfaf_3daDataManagement configuration
	// (transRefId, TS 29.576 §4.2.2.2) whose notification endpoints
	// receive the forwarded data.
	MFAFTransRef string
}

// ConfigFromEnv reads DCCF config:
//
//	UDSF_ENDPOINT            required — http(s):// base URL of the UDSF
//	UDSF_REQUEST_TIMEOUT     default 5s
//	UDSF_DIAL_TIMEOUT        default 3s
//	UDSF_IDLE_CONN_TIMEOUT   default 30s
//	DCCF_SBI_ADDR           default ":8080"
//	DCCF_PROBE_ADDR         default ":8081"
//	DCCF_METRICS_ADDR       default ":9090"
//	DCCF_NRF_ENDPOINT       optional — NRF base URL; empty skips registration
//	DCCF_ADVERTISED_FQDN    required when NRF registration is enabled
//	DCCF_INSTANCE_ID        optional — fixed NF instance UUID
//	DCCF_MFAF_ENDPOINT      optional — MFAF SBI base URL; enables the
//	                        MFAF fan-out on ingest (needs DCCF_MFAF_TRANSREF)
//	DCCF_MFAF_TRANSREF      optional — MFAF configuration id (transRefId)
//	                        whose consumers receive the forwarded data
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

	cfg.SBIAddr = config.String("DCCF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("DCCF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("DCCF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("DCCF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("DCCF_ADVERTISED_FQDN", "")
	cfg.MFAFEndpoint = config.String("DCCF_MFAF_ENDPOINT", "")
	cfg.MFAFTransRef = config.String("DCCF_MFAF_TRANSREF", "")
	if idStr := config.String("DCCF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("dccf: invalid DCCF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started DCCF.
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
		return nil, fmt.Errorf("dccf: state client: %w", err)
	}

	handlers := server.New(st, log)
	switch {
	case cfg.MFAFEndpoint != "" && cfg.MFAFTransRef != "":
		handlers.WithMFAF(server.NewMFAF(cfg.MFAFEndpoint, cfg.MFAFTransRef))
		log.Info("dccf: MFAF fan-out wired", "endpoint", cfg.MFAFEndpoint, "transRefId", cfg.MFAFTransRef)
	case cfg.MFAFEndpoint != "" || cfg.MFAFTransRef != "":
		log.Warn("dccf: MFAF fan-out NOT wired — DCCF_MFAF_ENDPOINT and DCCF_MFAF_TRANSREF must both be set")
	}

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
	sat := saturation.NewNF("dccf", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/ndccf-datamanagement/v1", server.Router(handlers))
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
		"DCCF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "ndccf-datamanagement-0",
			ServiceName:       "ndccf-datamanagement",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("dccf: nrf registrar: %w", err)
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

// MustNewFromEnv is the cmd/dccf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("dccf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("dccf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("dccf: build app: %w", err))
	}
	return app
}
