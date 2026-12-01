// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package lmf

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/lmf/internal/positioning"
	"github.com/makemytechnology/mmt-studio-core/nf/lmf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// Config carries the LMF binary's deployment configuration. The LMF
// is stateless-by-construction (no external store), so there is no
// UDSF config.
type Config struct {
	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	NRFEndpoint    string
	AdvertisedFQDN string

	// GnbSites is the static, operator-provisioned gNB geometry the
	// positioning engine anchors on (surveyed positions + optional
	// antenna config). Empty is allowed only for requests that carry
	// real positioning measurements; otherwise DetermineLocation returns
	// the TS 29.572 ProblemDetails error path.
	GnbSites []positioning.GnbSite

	// PRSResources is the provisioned PRS configuration (TS 38.211
	// §7.4.1.7) per gNB — the DL positioning reference signal the LMF
	// would distribute over NRPPa/LPP. Optional.
	PRSResources []positioning.PRSResource
}

// gnbSiteJSON is the LMF_GNB_SITES wire shape.
type gnbSiteJSON struct {
	ID      string  `json:"id"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	Alt     float64 `json:"alt,omitempty"`
	Antenna *struct {
		AzimuthDeg   float64 `json:"azimuthDeg"`
		BeamwidthDeg float64 `json:"beamwidthDeg"`
		DowntiltDeg  float64 `json:"downtiltDeg,omitempty"`
		NumBeams     int     `json:"numBeams"`
	} `json:"antenna,omitempty"`
}

// prsResourceJSON is the LMF_PRS_RESOURCES wire shape.
type prsResourceJSON struct {
	GnbID          string `json:"gnbId"`
	ResourceID     int    `json:"resourceId"`
	FrequencyLayer int    `json:"frequencyLayer,omitempty"`
	PeriodicityMS  int    `json:"periodicityMs"`
	NumRB          int    `json:"numRb"`
	NumSymbols     int    `json:"numSymbols"`
	CombSize       int    `json:"combSize"`
}

// parsePRSResources decodes LMF_PRS_RESOURCES into validated PRS
// resources (each clamped per TS 38.211 §7.4.1.7 by NewPRSResource).
func parsePRSResources(raw string) ([]positioning.PRSResource, error) {
	if raw == "" {
		return nil, nil
	}
	var in []prsResourceJSON
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil, fmt.Errorf("lmf: LMF_PRS_RESOURCES decode: %w", err)
	}
	out := make([]positioning.PRSResource, 0, len(in))
	for _, p := range in {
		out = append(out, positioning.NewPRSResource(
			p.GnbID, p.ResourceID, p.FrequencyLayer, p.PeriodicityMS, p.NumRB, p.NumSymbols, p.CombSize))
	}
	return out, nil
}

// parseGnbSites decodes the LMF_GNB_SITES JSON array into engine sites.
func parseGnbSites(raw string) ([]positioning.GnbSite, error) {
	if raw == "" {
		return nil, nil
	}
	var in []gnbSiteJSON
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil, fmt.Errorf("lmf: LMF_GNB_SITES decode: %w", err)
	}
	sites := make([]positioning.GnbSite, 0, len(in))
	for _, s := range in {
		site := positioning.GnbSite{ID: s.ID, Lat: s.Lat, Lon: s.Lon, Alt: s.Alt}
		if s.Antenna != nil {
			site.Antenna = &positioning.Antenna{
				AzimuthDeg:   s.Antenna.AzimuthDeg,
				BeamwidthDeg: s.Antenna.BeamwidthDeg,
				DowntiltDeg:  s.Antenna.DowntiltDeg,
				NumBeams:     s.Antenna.NumBeams,
			}
		}
		sites = append(sites, site)
	}
	return sites, nil
}

// ConfigFromEnv reads LMF config:
//
//	LMF_SBI_ADDR         default ":8080"
//	LMF_PROBE_ADDR       default ":8081"
//	LMF_METRICS_ADDR     default ":9090"
//	LMF_NRF_ENDPOINT     optional — NRF base URL; empty skips registration
//	LMF_ADVERTISED_FQDN  required when NRF registration is enabled
//	LMF_INSTANCE_ID      optional — fixed NF instance UUID
//	LMF_GNB_SITES        optional — JSON array of surveyed gNB sites
//	                     [{"id","lat","lon","alt?","antenna?":{azimuthDeg,
//	                     beamwidthDeg,numBeams}}] for the positioning engine
//	LMF_PRS_RESOURCES    optional — JSON array of PRS resources (TS 38.211
//	                     §7.4.1.7) [{"gnbId","resourceId","periodicityMs",
//	                     "numRb","numSymbols","combSize"}]
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.SBIAddr = config.String("LMF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("LMF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("LMF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("LMF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("LMF_ADVERTISED_FQDN", "")
	if idStr := config.String("LMF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("lmf: invalid LMF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	sites, err := parseGnbSites(config.String("LMF_GNB_SITES", ""))
	if err != nil {
		return cfg, err
	}
	cfg.GnbSites = sites
	prs, err := parsePRSResources(config.String("LMF_PRS_RESOURCES", ""))
	if err != nil {
		return cfg, err
	}
	cfg.PRSResources = prs
	return cfg, nil
}

// App is a built-but-not-started LMF.
type App struct {
	mgr    *lifecycle.Manager
	id     uuid.UUID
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

	engine := positioning.NewRegistry(cfg.GnbSites)
	engine.SetPRS(cfg.PRSResources)
	handlers := server.New(log, engine)
	log.Info("lmf: positioning engine ready", "gnbSites", engine.Len(), "prsResources", len(cfg.PRSResources))

	healthReg := health.New()
	// Stateless NF — readiness reduces to "process up".
	healthReg.Register("self", func(context.Context) error { return nil })

	metricsReg := metrics.New()

	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Saturation. The generic per-NF surface: SBI in-flight and
	// server-side tail, goroutines, heap against GOMEMLIMIT, and what
	// the collector costs. Mounted on the SBI router ONLY — brackets
	// on the probe router would count /saturation scrapes as load
	// against the gauge being read. See
	// platform/observability/saturation/nf.go.
	sat := saturation.NewNF("lmf", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/nlmf-loc/v1", server.Router(handlers))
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
		"LMF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "nlmf-loc-0",
			ServiceName:       "nlmf-loc",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("lmf: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{mgr: mgr, id: cfg.NfInstanceId, sbi: sbi, probe: probe, metric: metric}, nil
}

func (a *App) SBIAddr() string               { return a.sbi.Addr() }
func (a *App) ProbeAddr() string             { return a.probe.Addr() }
func (a *App) MetricsAddr() string           { return a.metric.Addr() }
func (a *App) NfInstanceId() uuid.UUID       { return a.id }
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithDeps is a composition helper (no NRF).
func NewWithDeps(sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{SBIAddr: sbiAddr, ProbeAddr: probeAddr, MetricsAddr: metricsAddr})
}

// MustNewFromEnv is the cmd/lmf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("lmf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("lmf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("lmf: build app: %w", err))
	}
	return app
}
