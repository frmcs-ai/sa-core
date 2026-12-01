// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package pcf

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/policy"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the PCF binary's deployment configuration.
type Config struct {
	// PolicyPath points at the YAML SM-policy file. Mandatory.
	PolicyPath string
	// UDSF is the platform/state client config (SM Policy
	// Association persistence).
	UDSF state.Config

	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	// NRFEndpoint enables NRF self-registration. Empty = skip.
	NRFEndpoint    string
	AdvertisedFQDN string

	// UDREndpoint enables the Nudr SM Policy Data fetch (TS 29.519).
	// Empty ⇒ the configured YAML policy stands alone.
	UDREndpoint string

	// AMFEndpoint enables URSP delivery to the UE via
	// N1N2MessageTransfer (TS 23.502 §4.2.4.3). Empty ⇒ UE policy
	// associations are created but not delivered.
	AMFEndpoint string
}

// ConfigFromEnv reads PCF config:
//
//	PCF_POLICY_PATH          required — path to YAML SM policy
//	UDSF_ENDPOINT            required — http(s):// base URL of the UDSF
//	UDSF_REQUEST_TIMEOUT     default 5s
//	UDSF_DIAL_TIMEOUT        default 3s
//	UDSF_IDLE_CONN_TIMEOUT   default 30s
//	PCF_SBI_ADDR             default ":8080"
//	PCF_PROBE_ADDR           default ":8081"
//	PCF_METRICS_ADDR         default ":9090"
//	PCF_NRF_ENDPOINT         optional — NRF base URL; empty skips registration
//	PCF_UDR_ENDPOINT         optional — UDR base URL for SM policy data
//	PCF_AMF_COMM_ENDPOINT    optional — AMF base URL for URSP delivery
//	PCF_ADVERTISED_FQDN      required when NRF registration is enabled
//	PCF_INSTANCE_ID          optional — fixed NF instance UUID
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.PolicyPath = config.MustString("PCF_POLICY_PATH")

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

	cfg.SBIAddr = config.String("PCF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("PCF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("PCF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("PCF_NRF_ENDPOINT", "")
	cfg.UDREndpoint = config.String("PCF_UDR_ENDPOINT", "")
	cfg.AMFEndpoint = config.String("PCF_AMF_COMM_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.String("PCF_ADVERTISED_FQDN", "")
	if idStr := config.String("PCF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("pcf: invalid PCF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

// App is a built-but-not-started PCF.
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

	pol, err := policy.Load(cfg.PolicyPath)
	if err != nil {
		return nil, fmt.Errorf("pcf: load policy: %w", err)
	}

	st, err := state.New(cfg.UDSF)
	if err != nil {
		return nil, fmt.Errorf("pcf: state client: %w", err)
	}

	handlers := server.New(pol, st, log)
	// UpdateNotify targets the per-association notificationUri the SMF
	// registered at Create (TS 29.512 §4.2.3.2) — no endpoint config.
	handlers.WithSMFNotify(client.NewSMFNotifier(client.SMFNotifyConfig{RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")}))
	// Npcf_PolicyAuthorization_Notify targets the per-app-session
	// evSubsc.notifUri the AF supplied (TS 29.514 §4.2.5.2) — no endpoint
	// config. The reverse loop only fires when the SMF reports a rule
	// outcome AND the AF subscribed to the matching event, so this is
	// safe to wire unconditionally.
	handlers.WithAFNotify(client.NewAFNotifier(client.AFNotifyConfig{RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")}))
	if cfg.UDREndpoint != "" {
		udrCli, err := client.NewUDR(client.UDRConfig{Endpoint: cfg.UDREndpoint, RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")})
		if err != nil {
			return nil, fmt.Errorf("pcf: udr client: %w", err)
		}
		handlers.WithUDR(udrCli)
	}
	if cfg.AMFEndpoint != "" {
		amfCli, err := client.NewAMF(client.AMFConfig{Endpoint: cfg.AMFEndpoint, RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")})
		if err != nil {
			return nil, fmt.Errorf("pcf: amf client: %w", err)
		}
		handlers.WithAMF(amfCli)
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
	sat := saturation.NewNF("pcf", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/npcf-smpolicycontrol/v1", server.Router(handlers))
	sbiRouter.Mount("/npcf-policyauthorization/v1", server.PolicyAuthRouter(handlers))
	sbiRouter.Mount("/npcf-ue-policy-control/v1", server.UEPolicyRouter(handlers))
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
		"PCF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{
			{
				ServiceInstanceId: "npcf-smpolicycontrol-0",
				ServiceName:       "npcf-smpolicycontrol",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
			{
				ServiceInstanceId: "npcf-policyauthorization-0",
				ServiceName:       "npcf-policyauthorization",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
			{
				ServiceInstanceId: "npcf-ue-policy-control-0",
				ServiceName:       "npcf-ue-policy-control",
				Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
				Scheme:            "http",
				NfServiceStatus:   "REGISTERED",
			},
		}, log)
	if err != nil {
		return nil, fmt.Errorf("pcf: nrf registrar: %w", err)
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

// SBIAddr returns the resolved Npcf endpoint.
func (a *App) SBIAddr() string { return a.sbi.Addr() }

// ProbeAddr returns the resolved probe endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// NfInstanceId returns this PCF's NF instance UUID.
func (a *App) NfInstanceId() uuid.UUID { return a.id }

// Run blocks until ctx is canceled or a signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithDeps is a composition helper for callers outside this
// package (state.Config wiring without env vars).
func NewWithDeps(policyPath, udsfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		PolicyPath: policyPath,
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

// NewWithDepsUDR is NewWithDeps plus a UDR endpoint, enabling the Nudr
// SM Policy Data override at SM Policy Association establishment.
func NewWithDepsUDR(policyPath, udsfEndpoint, udrEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		PolicyPath:  policyPath,
		UDREndpoint: udrEndpoint,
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
// "" skips the registrar. fqdn is what peers see in the NF Profile.
func NewWithDepsAndNRF(policyPath, udsfEndpoint, sbiAddr, probeAddr, metricsAddr, nrfURL, fqdn string) (*App, error) {
	return New(Config{
		PolicyPath: policyPath,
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

// MustNewFromEnv is the cmd/pcf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("pcf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("pcf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("pcf: build app: %w", err))
	}
	return app
}
