// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nwdaf

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/scheduler"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the NWDAF binary's deployment configuration.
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

	// ADRFEndpoint is the ADRF's data-management base URL. When set,
	// the NWDAF persists computed analytics for history (TS 23.288
	// §6.2.3.2).
	ADRFEndpoint string

	// DCCFEndpoint is the DCCF's data-management base URL. When set, the
	// AnLF computes NF load analytics (TS 23.288 §6.5) from the samples
	// the DCCF collected once; empty makes analytics requests fail closed.
	DCCFEndpoint string

	// Etcd enables periodic (repetition-period) notifications
	// (TS 29.520 §5.1.6.2.3 / §5.1.6.3.3) when Endpoints is non-empty:
	// the repetition-period timers live on the etcd-backed persistent
	// scheduler. Empty disables periodic firing (event-triggered
	// fan-out is unaffected).
	Etcd            leader.Config
	SchedulerPrefix string
}

// ConfigFromEnv reads NWDAF config:
//
//	UDSF_ENDPOINT            required — http(s):// base URL of the UDSF
//	UDSF_REQUEST_TIMEOUT     default 5s
//	UDSF_DIAL_TIMEOUT        default 3s
//	UDSF_IDLE_CONN_TIMEOUT   default 30s
//	NWDAF_SBI_ADDR           default ":8080"
//	NWDAF_PROBE_ADDR         default ":8081"
//	NWDAF_METRICS_ADDR       default ":9090"
//	NWDAF_NRF_ENDPOINT       optional — NRF base URL; empty skips registration
//	NWDAF_ADVERTISED_FQDN    required when NRF registration is enabled
//	NWDAF_INSTANCE_ID        optional — fixed NF instance UUID
//	NWDAF_DCCF_ENDPOINT      optional — DCCF data-mgmt base URL; enables
//	                         NF-load analytics from collected telemetry
//	ETCD_ENDPOINTS           optional — empty disables periodic
//	                         (repetition-period) notifications
//	NWDAF_SCHEDULER_PREFIX   default "/mmt/nwdaf/timers/"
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

	cfg.SBIAddr = config.String("NWDAF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("NWDAF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("NWDAF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("NWDAF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("NWDAF_ADVERTISED_FQDN", "")
	cfg.DCCFEndpoint = config.String("NWDAF_DCCF_ENDPOINT", "")
	cfg.ADRFEndpoint = config.String("NWDAF_ADRF_ENDPOINT", "")
	if eps := strings.TrimSpace(config.String("ETCD_ENDPOINTS", "")); eps != "" {
		etcdCfg, err := leader.ConfigFromEnv()
		if err != nil {
			return cfg, fmt.Errorf("nwdaf: etcd config: %w", err)
		}
		cfg.Etcd = etcdCfg
	}
	cfg.SchedulerPrefix = config.String("NWDAF_SCHEDULER_PREFIX", "")
	if idStr := config.String("NWDAF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("nwdaf: invalid NWDAF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started NWDAF.
type App struct {
	mgr       *lifecycle.Manager
	id        uuid.UUID
	st        *state.Client
	leader    *leader.Client
	scheduler *scheduler.Scheduler
	sbi       *httpComponent
	probe     *httpComponent
	metric    *httpComponent
}

// New constructs the App.
func New(cfg Config) (*App, error) {
	if cfg.NfInstanceId == uuid.Nil {
		cfg.NfInstanceId = uuid.New()
	}
	log := slog.Default()

	st, err := state.New(cfg.UDSF)
	if err != nil {
		return nil, fmt.Errorf("nwdaf: state client: %w", err)
	}

	handlers := server.New(st, log)
	if cfg.DCCFEndpoint != "" {
		handlers.WithCollector(client.NewDCCF(cfg.DCCFEndpoint))
		log.Info("nwdaf: DCCF data collector wired", "endpoint", cfg.DCCFEndpoint)
	}
	if cfg.ADRFEndpoint != "" {
		adrfCli, err := client.NewADRF(client.ADRFConfig{Endpoint: cfg.ADRFEndpoint, RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")})
		if err != nil {
			return nil, fmt.Errorf("nwdaf: adrf client: %w", err)
		}
		handlers.WithADRF(adrfCli)
		log.Info("nwdaf: ADRF analytics store wired", "endpoint", cfg.ADRFEndpoint)
	}

	// Periodic (repetition-period) notifications (TS 29.520
	// §5.1.6.2.3 / §5.1.6.3.3) are wired only if etcd is configured —
	// the timers live on the leader-fired persistent scheduler so a
	// periodic subscription keeps firing across pod kills. Without
	// etcd, periodic subscriptions are still accepted but never fire;
	// the computation-triggered fan-out is unaffected (same pattern as
	// nf/nrf heart-beat supervision).
	var (
		leaderCli *leader.Client
		sched     *scheduler.Scheduler
	)
	if len(cfg.Etcd.Endpoints) > 0 {
		leaderCli, err = leader.New(cfg.Etcd)
		if err != nil {
			return nil, fmt.Errorf("nwdaf: leader: %w", err)
		}
		prefix := cfg.SchedulerPrefix
		if prefix == "" {
			prefix = "/mmt/nwdaf/timers/"
		}
		sched, err = scheduler.New(scheduler.Config{
			Leader:           leaderCli,
			Prefix:           prefix,
			Tick:             config.OperatorDuration("NF_SCHEDULER_TICK"),
			FireTimeout:      config.OperatorDuration("SCHEDULER_LONG_FIRE_TIMEOUT"),
			OperationTimeout: config.OperatorDuration("SCHEDULER_OPERATION_TIMEOUT"),
			LeaderRetry:      config.OperatorDuration("SCHEDULER_LEADER_RETRY"),
			OnFire:           handlers.HandlePeriodicFire,
		})
		if err != nil {
			return nil, fmt.Errorf("nwdaf: scheduler: %w", err)
		}
		handlers.WithScheduler(sched)
	} else {
		log.Warn("nwdaf: periodic (repetition-period) notifications disabled — ETCD_ENDPOINTS empty; event-triggered fan-out unaffected")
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
	sat := saturation.NewNF("nwdaf", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/", server.Router(handlers))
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
		"NWDAF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{
			{
				ServiceInstanceId: "nnwdaf-eventssubscription-0",
				ServiceName:       "nnwdaf-eventssubscription",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
			{
				ServiceInstanceId: "nnwdaf-analyticsinfo-0",
				ServiceName:       "nnwdaf-analyticsinfo",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
			{
				ServiceInstanceId: "nnwdaf-mlmodelprovision-0",
				ServiceName:       "nnwdaf-mlmodelprovision",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
		}, log)
	if err != nil {
		return nil, fmt.Errorf("nwdaf: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	mgr.Register(st)
	// Scheduler requires a Started leader client — registration order
	// is start order (same as nf/nrf/app.go).
	if leaderCli != nil {
		mgr.Register(leaderCli)
		mgr.Register(sched)
	}
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{
		mgr: mgr, id: cfg.NfInstanceId, st: st,
		leader: leaderCli, scheduler: sched,
		sbi: sbi, probe: probe, metric: metric,
	}, nil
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

// MustNewFromEnv is the cmd/nwdaf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("nwdaf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("nwdaf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("nwdaf: build app: %w", err))
	}
	return app
}
