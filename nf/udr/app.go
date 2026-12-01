// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package udr

import (
	"context"
	"embed"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/db/migrate"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Config carries the UDR binary's deployment configuration.
type Config struct {
	DB           db.Config
	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	// NRFEndpoint enables NRF self-registration. Empty = skip.
	NRFEndpoint    string
	AdvertisedFQDN string

	// ShardMap shards the subscriber database by SUPI RANGE, one
	// Postgres per range, each labelled with the region that owns it.
	// Empty (the default) keeps the single-database UDR unchanged.
	//
	// Format and the reasoning behind range-not-hash are in
	// nf/udr/internal/store/sharded.go and shardmap.go.
	ShardMap string
}

// ConfigFromEnv reads UDR config from process env. Reuses
// db.ConfigFromEnv (PG_DSN required) and adds the three HTTP addrs:
//
//	UDR_SBI_ADDR      default ":8080"
//	UDR_PROBE_ADDR    default ":8081"
//	UDR_METRICS_ADDR  default ":9090"
func ConfigFromEnv() (Config, error) {
	var cfg Config
	dbCfg, err := db.ConfigFromEnv()
	if err != nil {
		return cfg, err
	}
	cfg.DB = dbCfg
	cfg.SBIAddr = config.String("UDR_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("UDR_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("UDR_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("UDR_NRF_ENDPOINT", "")
	cfg.ShardMap = config.String("UDR_SHARD_MAP", "")
	cfg.AdvertisedFQDN = config.String("UDR_ADVERTISED_FQDN", "")
	if idStr := config.String("UDR_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("udr: invalid UDR_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started UDR process.
type App struct {
	mgr *lifecycle.Manager
	// pool and migrate are shard 0 — the whole database in the
	// unsharded default. pools/migrations hold every shard.
	pool       *db.Pool
	migrate    *migrate.Runner
	pools      []*db.Pool
	migrations []*migrate.Runner
	sbi        *httpComponent
	probe      *httpComponent
	metric     *httpComponent
}

// New constructs an App. Listeners bind eagerly; the bound port can
// be read via SBIAddr / ProbeAddr / MetricsAddr before Run.
func New(cfg Config) (*App, error) {
	if cfg.NfInstanceId == uuid.Nil {
		cfg.NfInstanceId = uuid.New()
	}
	log := slog.Default()

	backends, err := buildBackends(cfg, log)
	if err != nil {
		return nil, err
	}
	handlers := server.New(backends.store, log)

	healthReg := health.New()
	// One CRITICAL check per shard, named by region. A UDR that
	// cannot reach one region's subscriber database is not ready to
	// serve, and the check name is what turns the page into "eu-west
	// is unreachable" rather than "some subscribers are failing".
	for i := range backends.pools {
		healthReg.Register(backends.healthName(i), backends.pools[i].Check)
	}
	pool := backends.pools[0]

	metricsReg := metrics.New()

	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Saturation. The generic per-NF surface: SBI in-flight and
	// server-side tail, goroutines, heap against GOMEMLIMIT, and what
	// the collector costs. Mounted on the SBI router ONLY — brackets
	// on the probe router would count /saturation scrapes as load
	// against the gauge being read. See
	// platform/observability/saturation/nf.go.
	sat := saturation.NewNF("udr", 0)
	// One Postgres source PER SHARD, named by the region that owns it.
	// A single aggregate would average a hot region against idle ones —
	// exactly the averaging the saturation model exists to avoid, and
	// the shard that binds is the one an operator needs named.
	for i := range backends.pools {
		sat.Reg.Add(db.NewSaturationSource(backends.satName(i), backends.pools[i]))
	}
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
		"UDR", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "nudr-dr-0",
			ServiceName:       "nudr-dr",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v2", ApiFullVersion: "2.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("udr: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	// Order: pool first (migrate needs DB), then migrations apply,
	// then HTTP. Reverse on stop: HTTP drains, then migrate (no-op),
	// then pool closes.
	for _, p := range backends.pools {
		mgr.Register(p)
	}
	for _, m := range backends.migrations {
		mgr.Register(m)
	}
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{
		mgr:        mgr,
		pool:       pool,
		migrate:    backends.migrations[0],
		pools:      backends.pools,
		migrations: backends.migrations,
		sbi:        sbi,
		probe:      probe,
		metric:     metric,
	}, nil
}

// NewWithDBAndNRF is New + NRF self-registration. nrfURL "" skips
// the registrar. fqdn is what peers see in the NF Profile (tests
// supply "host:port" so peer NFs can dial back).
func NewWithDBAndNRF(dsn, sbiAddr, probeAddr, metricsAddr, nrfURL, fqdn string) (*App, error) {
	return New(Config{
		DB: db.Config{
			DSN:               dsn,
			MaxConns:          4,
			MinConns:          1,
			ConnectTimeout:    5e9,
			HealthCheckPeriod: 5e9,
		},
		SBIAddr:        sbiAddr,
		ProbeAddr:      probeAddr,
		MetricsAddr:    metricsAddr,
		NRFEndpoint:    nrfURL,
		AdvertisedFQDN: fqdn,
	})
}

// SBIAddr returns the resolved Nudr endpoint.
func (a *App) SBIAddr() string { return a.sbi.Addr() }

// ProbeAddr returns the resolved /healthz+/readyz endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// Pool exposes the underlying *db.Pool for integration tests that
// want to seed rows out-of-band.
func (a *App) Pool() *db.Pool { return a.pool }

// Run starts every component and blocks until ctx is canceled or a
// shutdown signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// MustNewFromEnv panics on any startup failure — used by main.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("udr"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("udr: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("udr: build app: %w", err))
	}
	return app
}
