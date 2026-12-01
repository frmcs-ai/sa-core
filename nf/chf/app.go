// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package chf

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/chf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the CHF binary's deployment configuration.
type Config struct {
	// GrantVolume is the online-quota grant size (bytes) issued per
	// rating group on Create/Update. Deployment-owned; no product default.
	GrantVolume int64
	// SessionCredit caps total units grantable per charging session
	// (the prepaid-balance analogue). Deployment-owned.
	SessionCredit int64
	// ValiditySeconds is the validity window advertised with each grant.
	ValiditySeconds int
	// UnitCost is the monetary cost per unit, used to rate the CDR.
	UnitCost float64
	// UDSF is the platform/state client config (charging-session
	// persistence).
	UDSF state.Config

	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	// NRFEndpoint enables NRF self-registration. Empty = skip.
	NRFEndpoint    string
	AdvertisedFQDN string
}

// ConfigFromEnv reads CHF config:
//
//	CHF_GRANT_VOLUME_BYTES         required positive grant size
//	CHF_SESSION_CREDIT_BYTES       required positive prepaid cap
//	CHF_QUOTA_VALIDITY_SECONDS     required positive validity interval
//	CHF_UNIT_COST                  required non-negative monetary cost per byte
//	UDSF_ENDPOINT            required — http(s):// base URL of the UDSF
//	UDSF_REQUEST_TIMEOUT     default 5s
//	UDSF_DIAL_TIMEOUT        default 3s
//	UDSF_IDLE_CONN_TIMEOUT   default 30s
//	CHF_SBI_ADDR             default ":8080"
//	CHF_PROBE_ADDR           default ":8081"
//	CHF_METRICS_ADDR         default ":9090"
//	CHF_NRF_ENDPOINT         optional — NRF base URL; empty skips registration
//	CHF_ADVERTISED_FQDN      required when NRF registration is enabled
//	CHF_INSTANCE_ID          optional — fixed NF instance UUID
func ConfigFromEnv() (Config, error) {
	var cfg Config
	gv, err := config.Int64("CHF_GRANT_VOLUME_BYTES", 0)
	if err != nil {
		return cfg, err
	}
	cfg.GrantVolume = gv
	if cfg.GrantVolume <= 0 {
		return cfg, fmt.Errorf("chf: CHF_GRANT_VOLUME_BYTES must be configured as a positive integer")
	}
	sc, err := config.Int64("CHF_SESSION_CREDIT_BYTES", 0)
	if err != nil {
		return cfg, err
	}
	cfg.SessionCredit = sc
	if cfg.SessionCredit <= 0 {
		return cfg, fmt.Errorf("chf: CHF_SESSION_CREDIT_BYTES must be configured as a positive integer")
	}
	vs, err := config.Int("CHF_QUOTA_VALIDITY_SECONDS", 0)
	if err != nil {
		return cfg, err
	}
	cfg.ValiditySeconds = vs
	if cfg.ValiditySeconds <= 0 {
		return cfg, fmt.Errorf("chf: CHF_QUOTA_VALIDITY_SECONDS must be configured as a positive integer")
	}
	uc, err := config.Float64("CHF_UNIT_COST", 0)
	if err != nil {
		return cfg, err
	}
	cfg.UnitCost = uc
	if cfg.UnitCost < 0 {
		return cfg, fmt.Errorf("chf: CHF_UNIT_COST must be configured as a non-negative number")
	}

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

	cfg.SBIAddr = config.String("CHF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("CHF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("CHF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("CHF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("CHF_ADVERTISED_FQDN", "")
	if idStr := config.String("CHF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("chf: invalid CHF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started CHF.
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
		return nil, fmt.Errorf("chf: state client: %w", err)
	}

	handlers := server.New(st, server.Config{
		GrantVolume:     cfg.GrantVolume,
		SessionCredit:   cfg.SessionCredit,
		ValiditySeconds: cfg.ValiditySeconds,
		UnitCost:        cfg.UnitCost,
	}, log)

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
	sat := saturation.NewNF("chf", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/nchf-convergedcharging/v3", server.Router(handlers))
	// Read-only OAM/observability surface for the core-console Charging view.
	sbiRouter.Mount("/api/chf", server.OAMRouter(handlers))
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

	// Optional NRF self-registration; built last so the NF advertises
	// itself only after SBI is accepting.
	nrfReg, err := nrfreg.QuickRegistrar(cfg.NRFEndpoint, cfg.NfInstanceId,
		"CHF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "nchf-convergedcharging-0",
			ServiceName:       "nchf-convergedcharging",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v3", ApiFullVersion: "3.4.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("chf: nrf registrar: %w", err)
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

// SBIAddr returns the resolved Nchf endpoint.
func (a *App) SBIAddr() string { return a.sbi.Addr() }

// ProbeAddr returns the resolved probe endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// NfInstanceId returns this CHF's NF instance UUID.
func (a *App) NfInstanceId() uuid.UUID { return a.id }

// Run blocks until ctx is canceled or a signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithDeps is a composition helper for callers outside this package
// (state.Config wiring without env vars).
func NewWithDeps(grantVolume int64, udsfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return NewWithDepsQuota(grantVolume, 0, udsfEndpoint, sbiAddr, probeAddr, metricsAddr)
}

// NewWithDepsQuota is NewWithDeps with an explicit session-credit
// ceiling (0 = default), for exercising the online-charging quota
// engine.
func NewWithDepsQuota(grantVolume, sessionCredit int64, udsfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		GrantVolume:   grantVolume,
		SessionCredit: sessionCredit,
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

// NewWithDepsAndNRF is NewWithDeps + NRF self-registration. nrfURL ""
// skips the registrar. fqdn is what peers see in the NF Profile.
func NewWithDepsAndNRF(grantVolume int64, udsfEndpoint, sbiAddr, probeAddr, metricsAddr, nrfURL, fqdn string) (*App, error) {
	return New(Config{
		GrantVolume: grantVolume,
		UDSF: state.Config{
			Endpoint:        udsfEndpoint,
			APIVersion:      "v1",
			RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		},
		SBIAddr:        sbiAddr,
		ProbeAddr:      probeAddr,
		MetricsAddr:    metricsAddr,
		NRFEndpoint:    nrfURL,
		AdvertisedFQDN: fqdn,
	})
}

// MustNewFromEnv is the cmd/chf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("chf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("chf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("chf: build app: %w", err))
	}
	return app
}
