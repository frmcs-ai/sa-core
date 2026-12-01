// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nrf

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"

	"github.com/go-chi/chi/v5"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/heartbeat"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/store"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/db/migrate"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/scheduler"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Config carries the NRF binary's deployment configuration.
type Config struct {
	DB          db.Config
	SBIAddr     string
	ProbeAddr   string
	MetricsAddr string

	// DiscoveryValiditySeconds is the operator-selected validityPeriod
	// returned by Nnrf_NFDiscovery (TS 29.510 §6.2.6.2.2). The TS defines
	// the field, not an operator-independent value, so source code must not
	// invent one.
	DiscoveryValiditySeconds int

	// DiscoveryCacheTTL bounds local registry caching. This is deployment
	// policy rather than a 3GPP timer and therefore has no source default.
	DiscoveryCacheTTL time.Duration

	// Etcd enables heart-beat supervision (TS 29.510 §5.2.2.3.2)
	// when Endpoints is non-empty; otherwise supervision is disabled
	// and profiles are never auto-SUSPENDED.
	Etcd            leader.Config
	SchedulerPrefix string

	// HeartbeatSeconds is the NRF's preconfigured heart-beat interval
	// granted to registering NFs when they propose none (or an
	// out-of-bounds value). <= 0 means timers.NFHeartbeatDefault.
	HeartbeatSeconds int

	// UpstreamNRF is the parent NRF in a hierarchy (TS 29.510 §6.1.6):
	// the SBI root of the NRF this one escalates to when its own
	// registry has no candidate. Empty (the default) keeps this NRF
	// flat. See nf/nrf/internal/server/hierarchy.go for why the
	// hierarchy exists at 500M and what bounds the recursion.
	UpstreamNRF string
}

// ConfigFromEnv reads NRF config from process env:
//
//	PG_DSN (and friends)    from platform/db.ConfigFromEnv
//	NRF_SBI_ADDR            default ":8080"
//	NRF_PROBE_ADDR          default ":8081"
//	NRF_METRICS_ADDR        default ":9090"
//	ETCD_ENDPOINTS          optional — empty disables heart-beat supervision
//	NRF_SCHEDULER_PREFIX    default "/mmt/nrf/timers/"
//	NRF_HEARTBEAT_SECONDS   default timers.NFHeartbeatDefault
//	NRF_DISCOVERY_VALIDITY_SECONDS required — positive operator policy
//	NRF_DISCOVERY_CACHE_TTL required — positive unitful duration
func ConfigFromEnv() (Config, error) {
	var cfg Config
	dbCfg, err := db.ConfigFromEnv()
	if err != nil {
		return cfg, err
	}
	cfg.DB = dbCfg
	cfg.SBIAddr = config.String("NRF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("NRF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("NRF_METRICS_ADDR", "")

	if eps := strings.TrimSpace(config.String("ETCD_ENDPOINTS", "")); eps != "" {
		etcdCfg, err := leader.ConfigFromEnv()
		if err != nil {
			return cfg, fmt.Errorf("nrf: etcd config: %w", err)
		}
		cfg.Etcd = etcdCfg
	}
	cfg.SchedulerPrefix = config.String("NRF_SCHEDULER_PREFIX", "")
	cfg.UpstreamNRF = strings.TrimSpace(config.String("NRF_UPSTREAM", ""))
	hb, err := config.Int("NRF_HEARTBEAT_SECONDS", int(timers.NFHeartbeatDefault/time.Second))
	if err != nil {
		return cfg, fmt.Errorf("nrf: invalid NRF_HEARTBEAT_SECONDS: %w", err)
	}
	cfg.HeartbeatSeconds = hb
	validity, err := config.Int("NRF_DISCOVERY_VALIDITY_SECONDS", 0)
	if err != nil {
		return cfg, fmt.Errorf("nrf: invalid NRF_DISCOVERY_VALIDITY_SECONDS: %w", err)
	}
	if validity <= 0 {
		return cfg, errors.New("nrf: NRF_DISCOVERY_VALIDITY_SECONDS must be a positive integer")
	}
	cfg.DiscoveryValiditySeconds = validity
	cacheTTL, err := config.Duration("NRF_DISCOVERY_CACHE_TTL", 0)
	if err != nil {
		return cfg, fmt.Errorf("nrf: invalid NRF_DISCOVERY_CACHE_TTL: %w", err)
	}
	if cacheTTL <= 0 {
		return cfg, errors.New("nrf: NRF_DISCOVERY_CACHE_TTL must be a positive duration")
	}
	cfg.DiscoveryCacheTTL = cacheTTL
	return cfg, nil
}

// App is a built-but-not-started NRF.
type App struct {
	mgr       *lifecycle.Manager
	pool      *db.Pool
	migrate   *migrate.Runner
	leader    *leader.Client
	scheduler *scheduler.Scheduler
	sbi       *httpComponent
	probe     *httpComponent
	metric    *httpComponent
}

// New constructs an App.
func New(cfg Config) (*App, error) {
	log := slog.Default()
	if cfg.DiscoveryValiditySeconds <= 0 {
		return nil, errors.New("nrf: DiscoveryValiditySeconds must be positive")
	}
	if cfg.DiscoveryCacheTTL <= 0 {
		return nil, errors.New("nrf: DiscoveryCacheTTL must be positive")
	}

	pool, err := db.New(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("nrf: db pool: %w", err)
	}
	mig, err := migrate.New(migrate.Config{DSN: db.MigrateDSN()}, migrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("nrf: migrate: %w", err)
	}

	st := store.NewPostgres(pool)
	sup := heartbeat.New(st, cfg.HeartbeatSeconds, log)

	// Heart-beat supervision (TS 29.510 §5.2.2.3.2) is wired only if
	// etcd is configured. Without it the NRF still grants heart-beat
	// intervals but never flips stale profiles to SUSPENDED.
	var (
		leaderCli *leader.Client
		sched     *scheduler.Scheduler
	)
	if len(cfg.Etcd.Endpoints) > 0 {
		leaderCli, err = leader.New(cfg.Etcd)
		if err != nil {
			return nil, fmt.Errorf("nrf: leader: %w", err)
		}
		prefix := cfg.SchedulerPrefix
		if prefix == "" {
			prefix = "/mmt/nrf/timers/"
		}
		sched, err = scheduler.New(scheduler.Config{
			Leader:           leaderCli,
			Prefix:           prefix,
			Tick:             config.OperatorDuration("NF_SCHEDULER_TICK"),
			FireTimeout:      config.OperatorDuration("SCHEDULER_SHORT_FIRE_TIMEOUT"),
			OperationTimeout: config.OperatorDuration("SCHEDULER_OPERATION_TIMEOUT"),
			LeaderRetry:      config.OperatorDuration("SCHEDULER_LEADER_RETRY"),
			OnFire:           sup.HandleFire,
		})
		if err != nil {
			return nil, fmt.Errorf("nrf: scheduler: %w", err)
		}
		sup.AttachScheduler(sched)
	} else {
		log.Warn("nrf: heart-beat supervision disabled — ETCD_ENDPOINTS empty; stale NF profiles will not be SUSPENDED")
	}

	mgmtHandlers := server.New(st, sup, log)
	discHandlers := server.NewDisc(st, log, cfg.DiscoveryValiditySeconds, cfg.DiscoveryCacheTTL)
	// Connect management mutations to the discovery cache. These are
	// two handler trees over ONE store, so without this a
	// deregistered NF stays discoverable until the TTL and a
	// freshly registered one is invisible for the same window --
	// which at bring-up makes consumers fail discovery and back off,
	// reading exactly like a dependency outage.
	mgmtHandlers.SetProfileChangeHook(discHandlers.InvalidateDiscovery)
	if cfg.UpstreamNRF != "" {
		discHandlers.Upstream = server.NewHTTPUpstream(cfg.UpstreamNRF)
		log.Info("nrf: hierarchical discovery armed (TS 29.510 §6.1.6)",
			"upstream", cfg.UpstreamNRF, "maxHops", server.DefaultMaxHops)
	}

	healthReg := health.New()
	healthReg.Register("postgres", pool.Check)

	metricsReg := metrics.New()

	// SBI mounts the two services under their TS 29.510 §6.1.1 /
	// §6.2.1 server URL prefixes. The generated chi-routers emit
	// bare paths, so the mount point IS the prefix.
	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Saturation. The generic per-NF surface: SBI in-flight and
	// server-side tail, goroutines, heap against GOMEMLIMIT, and what
	// the collector costs. Mounted on the SBI router ONLY — brackets
	// on the probe router would count /saturation scrapes as load
	// against the gauge being read. See
	// platform/observability/saturation/nf.go.
	sat := saturation.NewNF("nrf", 0)
	// Postgres is process-per-connection, so the pool binds long before
	// CPU does. Registering it means the next time it binds the report
	// names it, instead of the SBI pool lesson being relearned here.
	sat.Reg.Add(db.NewSaturationSource("nrf-postgres", pool))
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/nnrf-nfm/v1", server.Router(mgmtHandlers))
	sbiRouter.Mount("/nnrf-disc/v1", server.DiscRouter(discHandlers))

	// Nnrf_AccessToken (TS 29.510 §6.3 / RFC 6749 client_credentials,
	// Phase 4 SBI hardening). Opt-in via NRF_TOKEN_SECRET — the shared
	// SBI HMAC secret producers verify with. Only REGISTERED NFs get
	// tokens; audience = the requested target NF type.
	if secret := strings.TrimSpace(os.Getenv("NRF_TOKEN_SECRET")); secret != "" {
		const nrfID = "mmt-nrf" // issuer label; NRF replicas share the secret
		sbiRouter.Post("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
				return
			}
			if r.PostForm.Get("grant_type") != "client_credentials" {
				http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
				return
			}
			reqID, err := uuid.Parse(r.PostForm.Get("nfInstanceId"))
			target := strings.ToUpper(strings.TrimSpace(r.PostForm.Get("targetNfType")))
			if err != nil || target == "" {
				http.Error(w, `{"error":"invalid_request","error_description":"nfInstanceId + targetNfType required"}`, http.StatusBadRequest)
				return
			}
			prof, gerr := st.Get(r.Context(), reqID)
			if gerr != nil || prof == nil {
				http.Error(w, `{"error":"invalid_client","error_description":"requester not registered"}`, http.StatusBadRequest)
				return
			}
			const ttl = int64(3600)
			now := time.Now().Unix()
			tok, merr := nrfreg.MintToken([]byte(secret), nrfreg.TokenClaims{
				Iss: nrfID, Sub: reqID.String(), Aud: target,
				Scope: r.PostForm.Get("scope"), Iat: now, Exp: now + ttl,
			})
			if merr != nil {
				http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": tok, "token_type": "Bearer", "expires_in": ttl,
			})
		})
		slog.Default().Info("nrf: Nnrf_AccessToken (OAuth2) mounted at /oauth2/token")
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

	mgr := lifecycle.New(lifecycle.Logger(log))
	mgr.Register(pool)
	mgr.Register(mig)
	// Scheduler requires a Started leader client — registration order
	// is start order.
	if leaderCli != nil {
		mgr.Register(leaderCli)
		mgr.Register(sched)
	}
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)

	return &App{
		mgr: mgr, pool: pool, migrate: mig,
		leader: leaderCli, scheduler: sched,
		sbi: sbi, probe: probe, metric: metric,
	}, nil
}

func (a *App) SBIAddr() string     { return a.sbi.Addr() }
func (a *App) ProbeAddr() string   { return a.probe.Addr() }
func (a *App) MetricsAddr() string { return a.metric.Addr() }
func (a *App) Pool() *db.Pool      { return a.pool }

// Run starts every component and blocks until ctx is canceled.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithDB is a composition helper for test callers outside this
// package who cannot construct db.Config directly.
func NewWithDB(dsn, sbiAddr, probeAddr, metricsAddr string,
	discoveryValiditySeconds int, discoveryCacheTTL time.Duration) (*App, error) {
	return New(Config{
		DB: db.Config{
			DSN:               dsn,
			MaxConns:          4,
			MinConns:          1,
			ConnectTimeout:    5e9, // 5s
			HealthCheckPeriod: 5e9,
		},
		SBIAddr:                  sbiAddr,
		ProbeAddr:                probeAddr,
		MetricsAddr:              metricsAddr,
		DiscoveryValiditySeconds: discoveryValiditySeconds,
		DiscoveryCacheTTL:        discoveryCacheTTL,
	})
}

// MustNewFromEnv panics on any startup failure — used by main.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("nrf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("nrf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("nrf: build app: %w", err))
	}
	return app
}
