// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nssf

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/nssf/internal/policy"
	"github.com/makemytechnology/mmt-studio-core/nf/nssf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the NSSF binary's deployment configuration.
type Config struct {
	// PolicyPath points at the YAML policy file. Mandatory.
	PolicyPath string
	// UDSFEndpoint enables the Nnssf_NSSAIAvailability service
	// (per-NF S-NSSAI availability persistence). Empty ⇒ only the
	// stateless NSSelection query is served.
	UDSFEndpoint string
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string
	// NRFEndpoint enables NRF registration + heart-beat (TS 29.510
	// §5.2.2.2 / §5.2.2.3.2). Empty ⇒ the NSSF is not discoverable
	// via NFDiscovery (static-config consumers only).
	NRFEndpoint    string
	NfInstanceId   uuid.UUID
	AdvertisedFQDN string
}

// ConfigFromEnv reads NSSF config from process env:
//
//	NSSF_POLICY_PATH       required — path to YAML policy
//	NSSF_SBI_ADDR          default ":8080"
//	NSSF_PROBE_ADDR        default ":8081"
//	NSSF_METRICS_ADDR      default ":9090"
//	NSSF_NRF_ENDPOINT      optional — NRF base URL; empty skips registration
//	NSSF_ADVERTISED_FQDN   required when NRF registration is enabled
//	NSSF_INSTANCE_ID       optional — fixed NF instance UUID
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.PolicyPath = config.MustString("NSSF_POLICY_PATH")
	cfg.UDSFEndpoint = config.String("UDSF_ENDPOINT", "")
	cfg.SBIAddr = config.String("NSSF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("NSSF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("NSSF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("NSSF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("NSSF_ADVERTISED_FQDN", "")
	if idStr := config.String("NSSF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("nssf: invalid NSSF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started NSSF.
type App struct {
	mgr    *lifecycle.Manager
	pol    *policy.Policy
	sbi    *httpComponent
	probe  *httpComponent
	metric *httpComponent
}

// New constructs an App.
func New(cfg Config) (*App, error) {
	if cfg.NfInstanceId == uuid.Nil {
		cfg.NfInstanceId = uuid.New()
	}
	log := slog.Default()

	pol, err := policy.Load(cfg.PolicyPath)
	if err != nil {
		return nil, fmt.Errorf("nssf: load policy: %w", err)
	}

	handlers := server.New(pol, log)

	healthReg := health.New()
	// Pure-policy NF — readiness reduces to "policy loaded", which
	// is satisfied unconditionally by the time New returns.
	healthReg.Register("policy", func(context.Context) error { return nil })

	// Optional UDSF for the NSSAIAvailability service.
	var st *state.Client
	if cfg.UDSFEndpoint != "" {
		st, err = state.New(state.Config{
			Endpoint: cfg.UDSFEndpoint, APIVersion: "v1",
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"), DialTimeout: config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"), IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		})
		if err != nil {
			return nil, fmt.Errorf("nssf: state client: %w", err)
		}
		healthReg.RegisterDependency("udsf", st.Check)
	}

	metricsReg := metrics.New()

	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Saturation. The generic per-NF surface: SBI in-flight and
	// server-side tail, goroutines, heap against GOMEMLIMIT, and what
	// the collector costs. Mounted on the SBI router ONLY — brackets
	// on the probe router would count /saturation scrapes as load
	// against the gauge being read. See
	// platform/observability/saturation/nf.go.
	sat := saturation.NewNF("nssf", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/nnssf-nsselection/v2", server.Router(handlers))
	if st != nil {
		sbiRouter.Mount("/nnssf-nssaiavailability/v1",
			server.AvailabilityRouter(server.NewAvailability(st, log)))
	}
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

	services := []nrfreg.Service{{
		ServiceInstanceId: "nnssf-nsselection-0",
		ServiceName:       "nnssf-nsselection",
		Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v2", ApiFullVersion: "2.0.0"}},
		Scheme:            "http",
		NfServiceStatus:   "REGISTERED",
	}}
	if st != nil {
		services = append(services, nrfreg.Service{
			ServiceInstanceId: "nnssf-nssaiavailability-0",
			ServiceName:       "nnssf-nssaiavailability",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		})
	}
	nrfReg, err := nrfreg.QuickRegistrar(cfg.NRFEndpoint, cfg.NfInstanceId,
		"NSSF", cfg.AdvertisedFQDN, services, log)
	if err != nil {
		return nil, fmt.Errorf("nssf: nrf registrar: %w", err)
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

	return &App{mgr: mgr, pol: pol, sbi: sbi, probe: probe, metric: metric}, nil
}

func (a *App) SBIAddr() string     { return a.sbi.Addr() }
func (a *App) ProbeAddr() string   { return a.probe.Addr() }
func (a *App) MetricsAddr() string { return a.metric.Addr() }

func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithPolicy is a composition helper for tests.
func NewWithPolicy(policyPath, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		PolicyPath:  policyPath,
		SBIAddr:     sbiAddr,
		ProbeAddr:   probeAddr,
		MetricsAddr: metricsAddr,
	})
}

// NewWithUDSF is NewWithPolicy plus a UDSF endpoint, enabling the
// Nnssf_NSSAIAvailability service.
func NewWithUDSF(policyPath, udsfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		PolicyPath:   policyPath,
		UDSFEndpoint: udsfEndpoint,
		SBIAddr:      sbiAddr,
		ProbeAddr:    probeAddr,
		MetricsAddr:  metricsAddr,
	})
}

// MustNewFromEnv panics on any startup failure — used by main.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("nssf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("nssf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("nssf: build app: %w", err))
	}
	return app
}
