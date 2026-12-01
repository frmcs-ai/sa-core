// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ausf

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the AUSF binary's deployment configuration.
type Config struct {
	UDM          client.Config
	UDSF         state.Config
	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	// NRFEndpoint enables self-registration with the NRF. Empty =
	// skip (existing tests don't need to know about NRF).
	NRFEndpoint string
	// AdvertisedFQDN is the FQDN this AUSF publishes in its NF
	// Profile. Defaults to "ausf.5gc.svc.cluster.local"; tests pass
	// a "host:port" string so peer NFs can dial back.
	AdvertisedFQDN string
}

// ConfigFromEnv reads:
//
//	UDM_ENDPOINT                  required
//	UDM_{REQUEST,DIAL,IDLE_CONN}_TIMEOUT
//	UDSF_ENDPOINT                 required (substrate state)
//	UDSF_API_VERSION              default "v1"
//	UDSF_{REQUEST,DIAL,IDLE_CONN}_TIMEOUT
//	AUSF_INSTANCE_ID              UUID; auto-generated if unset
//	AUSF_SBI_ADDR                 default ":8080"
//	AUSF_PROBE_ADDR               default ":8081"
//	AUSF_METRICS_ADDR             default ":9090"
func ConfigFromEnv() (Config, error) {
	var cfg Config

	cfg.UDM.Endpoint = config.MustString("UDM_ENDPOINT")
	if d, err := config.Duration("UDM_REQUEST_TIMEOUT", 0); err == nil {
		cfg.UDM.RequestTimeout = d
	} else {
		return cfg, err
	}
	if d, err := config.Duration("UDM_DIAL_TIMEOUT", 0); err == nil {
		cfg.UDM.DialTimeout = d
	} else {
		return cfg, err
	}
	if d, err := config.Duration("UDM_IDLE_CONN_TIMEOUT", 0); err == nil {
		cfg.UDM.IdleConnTimeout = d
	} else {
		return cfg, err
	}

	cfg.UDSF.Endpoint = config.MustString("UDSF_ENDPOINT")
	cfg.UDSF.APIVersion = config.String("UDSF_API_VERSION", "")
	if d, err := config.Duration("UDSF_REQUEST_TIMEOUT", 0); err == nil {
		cfg.UDSF.RequestTimeout = d
	} else {
		return cfg, err
	}
	if d, err := config.Duration("UDSF_DIAL_TIMEOUT", 0); err == nil {
		cfg.UDSF.DialTimeout = d
	} else {
		return cfg, err
	}
	if d, err := config.Duration("UDSF_IDLE_CONN_TIMEOUT", 0); err == nil {
		cfg.UDSF.IdleConnTimeout = d
	} else {
		return cfg, err
	}

	if idStr := config.String("AUSF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("ausf: invalid AUSF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	} else {
		cfg.NfInstanceId = uuid.New()
	}

	cfg.SBIAddr = config.String("AUSF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("AUSF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("AUSF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("AUSF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("AUSF_ADVERTISED_FQDN", "")
	return cfg, nil
}

// App is the built-but-not-started AUSF.
type App struct {
	mgr    *lifecycle.Manager
	udm    *client.UDM
	state  *state.Client
	id     uuid.UUID
	sbi    *httpComponent
	probe  *httpComponent
	metric *httpComponent
}

// New constructs the AUSF App.
func New(cfg Config) (*App, error) {
	if cfg.NfInstanceId == uuid.Nil {
		cfg.NfInstanceId = uuid.New()
	}
	log := slog.Default()

	if cfg.UDM.Logger == nil {
		cfg.UDM.Logger = log
	}
	// UDM instance selection (TS 23.501 Annex E Model B). The AUSF and
	// the AMF are both UDM consumers, and the UDM was measured at 87.7%
	// of its work on 1 of 3 replicas — each consumer has to select for
	// itself or the fan-in stays as narrow as its narrowest client.
	var udmPool *nfpool.Pool
	if cfg.NRFEndpoint != "" {
		if nrfCli, nErr := nrfreg.New(nrfreg.Config{Endpoint: cfg.NRFEndpoint}); nErr != nil {
			log.Warn("ausf: NRF client for UDM selection not built; using the static endpoint",
				"err", nErr)
		} else if pl, pErr := nfpool.New(nfpool.Config{
			Target:   "UDM",
			Discover: nrfCli.PoolDiscoverer("UDM", "AUSF"),
			Logger:   log,
		}); pErr != nil {
			log.Warn("ausf: UDM instance pool not built; using the static endpoint", "err", pErr)
		} else {
			udmPool = pl
			cfg.UDM.NFPool = pl
		}
	}
	udm, err := client.New(cfg.UDM)
	if err != nil {
		return nil, fmt.Errorf("ausf: udm client: %w", err)
	}
	st, err := state.New(cfg.UDSF)
	if err != nil {
		return nil, fmt.Errorf("ausf: state client: %w", err)
	}

	handlers := server.New(udm, st, cfg.NfInstanceId, log)

	healthReg := health.New()
	healthReg.RegisterDependency("udm", udm.Check)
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
	sat := saturation.NewNF("ausf", 0)
	sbiRouter.Use(sat.Middleware())
	// SBI OAuth2 enforcement (Phase 4, TS 33.501 §13.4.1): with
	// AUSF_OAUTH2_SECRET set, every Nausf request must carry a Bearer
	// token minted by the NRF (audience AUSF). Empty = open (legacy).
	if sec := strings.TrimSpace(os.Getenv("AUSF_OAUTH2_SECRET")); sec != "" {
		sbiRouter.Use(nrfreg.RequireOAuth2([]byte(sec), "AUSF"))
		slog.Default().Info("ausf: SBI OAuth2 enforcement ON (audience AUSF)")
	}
	sbiRouter.Mount("/nausf-auth/v1", server.Router(handlers))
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

	// Optional NRF self-registration. Built last so the NF advertises
	// itself only after SBI is accepting.
	nrfReg, err := nrfreg.QuickRegistrar(cfg.NRFEndpoint, cfg.NfInstanceId,
		"AUSF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "nausf-auth-0",
			ServiceName:       "nausf-auth",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("ausf: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	if udmPool != nil {
		mgr.Register(udmPool)
	}
	mgr.Register(udm)
	mgr.Register(st)
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{
		mgr:    mgr,
		udm:    udm,
		state:  st,
		id:     cfg.NfInstanceId,
		sbi:    sbi,
		probe:  probe,
		metric: metric,
	}, nil
}

// SBIAddr returns the resolved Nausf endpoint.
func (a *App) SBIAddr() string { return a.sbi.Addr() }

// ProbeAddr returns the resolved probe endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// NfInstanceId returns this AUSF's NF instance UUID.
func (a *App) NfInstanceId() uuid.UUID { return a.id }

// Run blocks until ctx is canceled or a signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithDeps is a composition helper for callers outside this package
// who cannot construct client.Config / state.Config directly (they
// reference an internal subpackage). It builds the AUSF App from the
// endpoint URLs alone, with default HTTP timeouts.
func NewWithDeps(udmEndpoint, udsfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		UDM: client.Config{
			Endpoint:        udmEndpoint,
			RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		},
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

// NewWithDepsAndNRF is NewWithDeps + NRF self-registration. nrfURL
// "" skips the registrar (equivalent to NewWithDeps). fqdn is what
// peers will see in the NF Profile — tests pass "host:port" so
// downstream URL helpers can dial back to the ephemeral port.
func NewWithDepsAndNRF(udmEndpoint, udsfEndpoint, sbiAddr, probeAddr, metricsAddr, nrfURL, fqdn string) (*App, error) {
	return New(Config{
		UDM: client.Config{
			Endpoint:        udmEndpoint,
			RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		},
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

// MustNewFromEnv is the cmd/ausf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("ausf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("ausf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("ausf: build app: %w", err))
	}
	return app
}
