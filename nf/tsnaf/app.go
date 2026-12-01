// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package tsnaf

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/tsnaf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/tsnaf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the TSNAF binary's deployment configuration.
type Config struct {
	// PCFEndpoint is the PCF base URL. If empty and NRFEndpoint is
	// set, the TSNAF discovers a PCF via NRF (target-nf-type=PCF).
	PCFEndpoint string
	// UDSF is the platform/state client config (TSNAF-session persistence).
	UDSF state.Config

	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	// NRFEndpoint enables NRF self-registration + PCF discovery.
	NRFEndpoint    string
	AdvertisedFQDN string
}

// ConfigFromEnv reads TSNAF config:
//
//	TSNAF_PCF_ENDPOINT          PCF base URL; empty falls back to NRF discovery
//	UDSF_ENDPOINT            required — http(s):// base URL of the UDSF
//	UDSF_REQUEST_TIMEOUT     default 5s
//	UDSF_DIAL_TIMEOUT        default 3s
//	UDSF_IDLE_CONN_TIMEOUT   default 30s
//	TSNAF_SBI_ADDR              default ":8080"
//	TSNAF_PROBE_ADDR            default ":8081"
//	TSNAF_METRICS_ADDR          default ":9090"
//	TSNAF_NRF_ENDPOINT          optional — NRF base URL; enables register + discovery
//	TSNAF_ADVERTISED_FQDN       required when NRF registration is enabled
//	TSNAF_INSTANCE_ID           optional — fixed NF instance UUID
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.PCFEndpoint = config.String("TSNAF_PCF_ENDPOINT", "")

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

	cfg.SBIAddr = config.String("TSNAF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("TSNAF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("TSNAF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("TSNAF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("TSNAF_ADVERTISED_FQDN", "")
	if idStr := config.String("TSNAF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("tsnaf: invalid TSNAF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started TSNAF.
type App struct {
	mgr    *lifecycle.Manager
	id     uuid.UUID
	st     *state.Client
	pcf    *client.PCF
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

	// Resolve the PCF endpoint: explicit config wins; otherwise NRF
	// discovery (target-nf-type=PCF). One of the two must resolve.
	pcfEndpoint := cfg.PCFEndpoint
	if pcfEndpoint == "" && cfg.NRFEndpoint != "" {
		nrfCli, err := nrfreg.New(nrfreg.Config{Endpoint: cfg.NRFEndpoint, RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")})
		if err != nil {
			return nil, fmt.Errorf("tsnaf: nrf client: %w", err)
		}
		discCtx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("SBI_DISCOVERY_REQUEST_TIMEOUT"))
		dp, dErr := nrfCli.DiscoverFirst(discCtx, "PCF", "AF")
		cancel()
		if dErr == nil && dp.URL() != "" {
			pcfEndpoint = dp.URL()
			log.Info("tsnaf: NRF discovered PCF", "nfInstanceId", dp.NfInstanceId, "url", pcfEndpoint)
		} else {
			log.Warn("tsnaf: NRF PCF discovery failed", "err", dErr)
		}
	}
	if pcfEndpoint == "" {
		return nil, fmt.Errorf("tsnaf: no PCF endpoint (set TSNAF_PCF_ENDPOINT or TSNAF_NRF_ENDPOINT with a registered PCF)")
	}

	st, err := state.New(cfg.UDSF)
	if err != nil {
		return nil, fmt.Errorf("tsnaf: state client: %w", err)
	}

	pcf, err := client.NewPCF(client.PCFConfig{
		Endpoint:        pcfEndpoint,
		RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		DialTimeout:     config.OperatorDuration("UDSF_DIAL_TIMEOUT"),
		IdleConnTimeout: config.OperatorDuration("UDSF_IDLE_CONN_TIMEOUT"),
		Logger:          log,
	})
	if err != nil {
		return nil, fmt.Errorf("tsnaf: pcf client: %w", err)
	}

	handlers := server.New(pcf, st, log)

	healthReg := health.New()
	healthReg.RegisterDependency("udsf", st.Check)
	healthReg.RegisterDependency("pcf", pcf.Check)

	metricsReg := metrics.New()

	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Saturation. The generic per-NF surface: SBI in-flight and
	// server-side tail, goroutines, heap against GOMEMLIMIT, and what
	// the collector costs. Mounted on the SBI router ONLY — brackets
	// on the probe router would count /saturation scrapes as load
	// against the gauge being read. See
	// platform/observability/saturation/nf.go.
	sat := saturation.NewNF("tsnaf", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/ntsnaf-bridge/v1", server.Router(handlers))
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
		"AF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "ntsnaf-bridge-0",
			ServiceName:       "ntsnaf-bridge",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("tsnaf: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	mgr.Register(st)
	mgr.Register(pcf)
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{mgr: mgr, id: cfg.NfInstanceId, st: st, pcf: pcf, sbi: sbi, probe: probe, metric: metric}, nil
}

// SBIAddr returns the resolved TSNAF trigger-API endpoint.
func (a *App) SBIAddr() string { return a.sbi.Addr() }

// ProbeAddr returns the resolved probe endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// NfInstanceId returns this TSNAF's NF instance UUID.
func (a *App) NfInstanceId() uuid.UUID { return a.id }

// Run blocks until ctx is canceled or a signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithDeps is a composition helper (direct PCF endpoint, no NRF).
func NewWithDeps(pcfEndpoint, udsfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		PCFEndpoint: pcfEndpoint,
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

// NewWithDepsAndNRF is NewWithDeps + NRF self-registration/discovery.
// pcfEndpoint "" defers PCF resolution to NRF discovery.
func NewWithDepsAndNRF(pcfEndpoint, udsfEndpoint, sbiAddr, probeAddr, metricsAddr, nrfURL, fqdn string) (*App, error) {
	return New(Config{
		PCFEndpoint: pcfEndpoint,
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

// MustNewFromEnv is the cmd/tsnaf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("tsnaf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("tsnaf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("tsnaf: build app: %w", err))
	}
	return app
}
