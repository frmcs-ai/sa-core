// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package udm

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/server"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/sidf"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the UDM binary's deployment configuration.
type Config struct {
	UDR client.Config

	// UDSF is the UE-context store for the Nudm_UECM serving-AMF /
	// serving-SMSF registration context.
	//
	// That context is UE context, not subscription data: created at
	// registration, deleted at deregistration, rewritten on every
	// mobility and periodic registration. Holding it in the UDR put a
	// Postgres write transaction on the registration path, and at
	// 500M subscribers the periodic timer alone (T3512, 54 min) makes
	// that ~108,000 write transactions per second against a single
	// relational primary — a limit no instance size moves, because it
	// is the single-writer design and not the hardware.
	//
	// Empty Endpoint keeps the legacy UDR-backed behaviour, so a small
	// deployment that has no UDSF is byte-identical.
	// See docs/ARCHITECTURE-AT-500M.md §3.1.
	UDSF         state.Config
	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	// NRFEndpoint enables NRF self-registration. Empty = skip.
	NRFEndpoint    string
	AdvertisedFQDN string

	// HNKeys are the home-network private keys the SIDF uses to
	// de-conceal SUCIs (TS 33.501 §6.12.2), keyed by Home Network
	// Public Key Id. Empty means only null-scheme SUCIs / bare SUPIs
	// resolve.
	HNKeys []sidf.HNKey
}

// NewWithUDR is a composition helper for callers outside this package
// who cannot construct client.Config directly (it lives in an internal
// subpackage). It builds a UDM Config with sensible UDR HTTP timeouts
// and constructs the App.
func NewWithUDR(udrEndpoint, servingPLMN, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		UDR: client.Config{
			Endpoint:        udrEndpoint,
			ServingPLMN:     servingPLMN,
			RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		},
		SBIAddr:     sbiAddr,
		ProbeAddr:   probeAddr,
		MetricsAddr: metricsAddr,
	})
}

// NewWithUDRAndNRF is NewWithUDR + NRF self-registration. nrfURL ""
// skips the registrar. fqdn is what peers see in the NF Profile.
func NewWithUDRAndNRF(udrEndpoint, servingPLMN, sbiAddr, probeAddr, metricsAddr, nrfURL, fqdn string) (*App, error) {
	return New(Config{
		UDR: client.Config{
			Endpoint:        udrEndpoint,
			ServingPLMN:     servingPLMN,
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

// ConfigFromEnv reads UDM config:
//
//	UDR_ENDPOINT             required — http(s):// base URL of the UDR
//	UDM_SERVING_PLMN         required — 5/6 digit servingPlmnId for UDR paths
//	UDR_REQUEST_TIMEOUT      default 5s
//	UDR_DIAL_TIMEOUT         default 3s
//	UDR_IDLE_CONN_TIMEOUT    default 30s
//	UDM_SBI_ADDR             default ":8080"
//	UDM_PROBE_ADDR           default ":8081"
//	UDM_METRICS_ADDR         default ":9090"
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.UDR.Endpoint = config.MustString("UDR_ENDPOINT")
	cfg.UDR.ServingPLMN = config.MustString("UDM_SERVING_PLMN")
	// UDSF_ENDPOINT is OPTIONAL here, unlike in the NFs that cannot
	// serve without it: set it and the Nudm_UECM UE context moves off
	// the UDR, leave it and the legacy path is byte-identical.
	cfg.UDSF.Endpoint = config.String("UDSF_ENDPOINT", "")
	if cfg.UDSF.Endpoint != "" {
		cfg.UDSF.APIVersion = config.String("UDSF_API_VERSION", "")
		if d, derr := config.Duration("UDSF_REQUEST_TIMEOUT", 0); derr == nil {
			cfg.UDSF.RequestTimeout = d
		}
		if d, derr := config.Duration("UDSF_DIAL_TIMEOUT", 0); derr == nil {
			cfg.UDSF.DialTimeout = d
		}
		if d, derr := config.Duration("UDSF_IDLE_CONN_TIMEOUT", 0); derr == nil {
			cfg.UDSF.IdleConnTimeout = d
		}
	}

	rt, err := config.Duration("UDR_REQUEST_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.UDR.RequestTimeout = rt
	dt, err := config.Duration("UDR_DIAL_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.UDR.DialTimeout = dt
	it, err := config.Duration("UDR_IDLE_CONN_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.UDR.IdleConnTimeout = it

	cfg.SBIAddr = config.String("UDM_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("UDM_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("UDM_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("UDM_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("UDM_ADVERTISED_FQDN", "")
	if idStr := config.String("UDM_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("udm: invalid UDM_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	keys, err := parseHNKeys(config.String("UDM_HN_KEYS", ""))
	if err != nil {
		return cfg, err
	}
	cfg.HNKeys = keys
	return cfg, nil
}

// parseHNKeys decodes UDM_HN_KEYS — a JSON array of
// {"keyId":<int>,"privKeyHex":"<hex>"} — into SIDF keys.
func parseHNKeys(raw string) ([]sidf.HNKey, error) {
	if raw == "" {
		return nil, nil
	}
	var in []struct {
		KeyID      uint8  `json:"keyId"`
		PrivKeyHex string `json:"privKeyHex"`
	}
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil, fmt.Errorf("udm: UDM_HN_KEYS decode: %w", err)
	}
	keys := make([]sidf.HNKey, 0, len(in))
	for _, k := range in {
		keys = append(keys, sidf.HNKey{KeyID: k.KeyID, PrivKeyHex: k.PrivKeyHex})
	}
	return keys, nil
}

// App is the built-but-not-started UDM process.
type App struct {
	mgr    *lifecycle.Manager
	udr    *client.UDR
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

	if cfg.UDR.Logger == nil {
		cfg.UDR.Logger = log
	}
	// UDR INSTANCE SELECTION (TS 23.501 Annex E Model B).
	//
	// The UDM is the UDR's only consumer, which made this the worst
	// measured case of the h2c concentration: one UDM connection reached
	// one UDR pod, and a 3-replica UDR fleet ran 99.7% on one replica
	// (790 CPU-seconds against 1 and 1) through a 150,000-session rung.
	//
	// Nil pool (no NRF configured) keeps the static-endpoint behaviour.
	var udrPool *nfpool.Pool
	if cfg.NRFEndpoint != "" {
		if nrfCli, nErr := nrfreg.New(nrfreg.Config{Endpoint: cfg.NRFEndpoint}); nErr != nil {
			log.Warn("udm: NRF client for UDR selection not built; using the static endpoint",
				"err", nErr)
		} else if p, pErr := nfpool.New(nfpool.Config{
			Target:   "UDR",
			Discover: nrfCli.PoolDiscoverer("UDR", "UDM"),
			Logger:   log,
		}); pErr != nil {
			log.Warn("udm: UDR instance pool not built; using the static endpoint", "err", pErr)
		} else {
			udrPool = p
			cfg.UDR.NFPool = p
		}
	}
	udr, err := client.New(cfg.UDR)
	if err != nil {
		return nil, fmt.Errorf("udm: udr client: %w", err)
	}

	handlers := server.New(udr, sidf.New(cfg.HNKeys), log)

	healthReg := health.New()
	healthReg.RegisterDependency("udr", udr.Check)

	// UECM store selection. The handlers are untouched either way —
	// UECMStore is the seam, and this only chooses which side of it
	// the UE context lands on.
	var uecmStore server.UECMStore = udr
	var stateCli *state.Client
	if cfg.UDSF.Endpoint != "" {
		st, serr := state.New(cfg.UDSF)
		if serr != nil {
			return nil, fmt.Errorf("udm: udsf client: %w", serr)
		}
		stateCli = st
		uecmStore = client.NewUDSFContext(st)
		healthReg.RegisterDependency("udsf", st.Check)
		log.Info("udm: UE context in the UDSF (not the UDR)",
			"endpoint", cfg.UDSF.Endpoint)
	}

	metricsReg := metrics.New()

	sdmHandlers := server.NewSDM(udr, log)
	uecmHandlers := server.NewUECM(uecmStore, log)

	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Saturation. The generic per-NF surface: SBI in-flight and
	// server-side tail, goroutines, heap against GOMEMLIMIT, and what
	// the collector costs. Mounted on the SBI router ONLY — brackets
	// on the probe router would count /saturation scrapes as load
	// against the gauge being read. See
	// platform/observability/saturation/nf.go.
	sat := saturation.NewNF("udm", 0)
	sbiRouter.Use(sat.Middleware())
	// Nudm_SDM + Nudm_UECM under their service base paths; Nudm_UEAU
	// stays at root (the AUSF addresses the UDM without a base-path
	// prefix). Distinct prefixes avoid the {supi} vs {supiOrSuci}
	// param-name clash between the generated routers.
	sbiRouter.Mount("/nudm-sdm/v2", server.SDMRouter(sdmHandlers))
	sbiRouter.Mount("/nudm-uecm/v1", server.UECMRouter(uecmHandlers))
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
	// Operator trigger for the UDM-initiated NW deregistration
	// (TS 29.503 §5.3.2.3.2 — e.g. subscription withdrawn): pushes the
	// DeregistrationNotification to the registered AMF's callback.
	// Same runtime-management surface as /debug/log.
	probeRouter.Mount("/debug/udm", server.UECMAdminRouter(uecmHandlers))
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
		"UDM", cfg.AdvertisedFQDN,
		[]nrfreg.Service{
			{
				ServiceInstanceId: "nudm-ueau-0",
				ServiceName:       "nudm-ueau",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
			{
				ServiceInstanceId: "nudm-sdm-0",
				ServiceName:       "nudm-sdm",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v2", ApiFullVersion: "2.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
			{
				ServiceInstanceId: "nudm-uecm-0",
				ServiceName:       "nudm-uecm",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
		}, log)
	if err != nil {
		return nil, fmt.Errorf("udm: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	if udrPool != nil {
		mgr.Register(udrPool)
	}
	mgr.Register(udr)
	if stateCli != nil {
		mgr.Register(stateCli)
	}
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{
		mgr:    mgr,
		udr:    udr,
		sbi:    sbi,
		probe:  probe,
		metric: metric,
	}, nil
}

// SBIAddr returns the resolved Nudm endpoint.
func (a *App) SBIAddr() string { return a.sbi.Addr() }

// ProbeAddr returns the resolved probes endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// Run blocks until ctx is canceled or a signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// MustNewFromEnv is the cmd/udm entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("udm"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("udm: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("udm: build app: %w", err))
	}
	return app
}
