// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smsf

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/namf"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/smtx"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/scheduler"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Config carries the SMSF binary's deployment configuration.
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

	// AMFEndpoint enables MT SMS delivery (net→UE) + RP-ACK downlink
	// via Namf_Communication N1N2MessageTransfer. Empty ⇒ MT delivery
	// is unavailable (uplink relay still works).
	AMFEndpoint string

	// CHFEndpoint enables Nchf_ConvergedCharging SMS event charging
	// (one Create+Release pair per delivered short message, TS 32.291
	// §5.2.2.2 / §5.2.2.4). Empty ⇒ no charging — the pre-charging
	// behaviour, byte-identical on the SBI surface.
	CHFEndpoint string

	// UDMEndpoint enables the Nudm_UECM smsf-3gpp-access registration
	// lifecycle (TS 29.503 §5.3.2.2.5 / §5.3.2.4.5): Activate PUTs the
	// SmsfRegistration, Deactivate DELETEs it, both best-effort.
	// Empty ⇒ no UDM leg — the pre-UECM behaviour, byte-identical.
	UDMEndpoint string
	// PLMNMcc / PLMNMnc form the mandatory plmnId of the
	// SmsfRegistration (TS 29.503 Table 6.2.6.2.6-1). Defaults match
	// the test PLMN used across the repo.
	PLMNMcc string
	PLMNMnc string

	// Etcd wires the leader-elected persistent timer scheduler that
	// supervises the TS 24.011 SMC/SMR transactions (TC1*, TR1N).
	// Empty Endpoints ⇒ SM timers disabled (fire-and-forget sends,
	// the pre-supervision behaviour). Requires AMFEndpoint — the
	// timers exist to retransmit downlink CP-DATA.
	Etcd leader.Config

	// SchedulerPrefix is the etcd key prefix for SM timers.
	// Default "/mmt/smsf/timers/".
	SchedulerPrefix string
}

// ConfigFromEnv reads SMSF config:
//
//	UDSF_ENDPOINT            required — http(s):// base URL of the UDSF
//	UDSF_REQUEST_TIMEOUT     default 5s
//	UDSF_DIAL_TIMEOUT        default 3s
//	UDSF_IDLE_CONN_TIMEOUT   default 30s
//	SMSF_SBI_ADDR           default ":8080"
//	SMSF_PROBE_ADDR         default ":8081"
//	SMSF_METRICS_ADDR       default ":9090"
//	SMSF_NRF_ENDPOINT       optional — NRF base URL; empty skips registration
//	SMSF_AMF_COMM_ENDPOINT  optional — AMF Namf_Communication base URL for MT delivery
//	SMSF_CHF_ENDPOINT       optional — CHF base URL; set enables SMS event charging
//	SMSF_UDM_ENDPOINT       optional — UDM base URL; set enables the Nudm_UECM
//	                        smsf-3gpp-access registration on Activate/Deactivate
//	SMSF_PLMN_MCC           required three-digit MCC for SmsfRegistration
//	SMSF_PLMN_MNC           required two- or three-digit MNC
//	SMSF_ADVERTISED_FQDN    required when NRF registration is enabled
//	SMSF_INSTANCE_ID        optional — fixed NF instance UUID
//	ETCD_ENDPOINTS          optional — etcd peers; set enables the SM
//	                        timer scheduler (TC1*/TR1N supervision)
//	SMSF_SCHEDULER_PREFIX   default "/mmt/smsf/timers/"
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

	cfg.SBIAddr = config.String("SMSF_SBI_ADDR", "")
	cfg.ProbeAddr = config.String("SMSF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("SMSF_METRICS_ADDR", "")
	cfg.NRFEndpoint = config.String("SMSF_NRF_ENDPOINT", "")
	cfg.AMFEndpoint = config.String("SMSF_AMF_COMM_ENDPOINT", "")
	cfg.CHFEndpoint = config.String("SMSF_CHF_ENDPOINT", "")
	cfg.UDMEndpoint = config.String("SMSF_UDM_ENDPOINT", "")
	cfg.PLMNMcc = config.String("SMSF_PLMN_MCC", "")
	cfg.PLMNMnc = config.String("SMSF_PLMN_MNC", "")
	if !decimalWidth(cfg.PLMNMcc, 3, 3) || !decimalWidth(cfg.PLMNMnc, 2, 3) {
		return cfg, fmt.Errorf("smsf: explicit SMSF_PLMN_MCC (3 digits) and SMSF_PLMN_MNC (2 or 3 digits) are required")
	}
	cfg.AdvertisedFQDN = config.String("SMSF_ADVERTISED_FQDN", "")
	if eps := strings.TrimSpace(config.String("ETCD_ENDPOINTS", "")); eps != "" {
		etcdCfg, err := leader.ConfigFromEnv()
		if err != nil {
			return cfg, fmt.Errorf("smsf: etcd config: %w", err)
		}
		cfg.Etcd = etcdCfg
	}
	cfg.SchedulerPrefix = config.String("SMSF_SCHEDULER_PREFIX", "")
	if idStr := config.String("SMSF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("smsf: invalid SMSF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	return cfg, nil
}

func decimalWidth(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum {
		return false
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

// App is a built-but-not-started SMSF.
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
		return nil, fmt.Errorf("smsf: state client: %w", err)
	}

	handlers := server.New(st, log)
	var amfCli *namf.Client
	if cfg.AMFEndpoint != "" {
		amfCli, err = namf.New(namf.Config{Endpoint: cfg.AMFEndpoint, RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")})
		if err != nil {
			return nil, fmt.Errorf("smsf: namf client: %w", err)
		}
		handlers.WithAMF(amfCli)
	}

	// Optional Nchf_ConvergedCharging integration — the SMSF is the
	// charging trigger for the SMS event (same client shape + best-
	// effort posture as the SMF's).
	var chfCli *client.CHF
	if cfg.CHFEndpoint != "" {
		chfCli, err = client.NewCHF(client.CHFConfig{
			Endpoint:        cfg.CHFEndpoint,
			RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
			Logger:          log,
		})
		if err != nil {
			return nil, fmt.Errorf("smsf: chf client: %w", err)
		}
		handlers.WithCharging(chfCli)
	} else {
		log.Warn("smsf: no CHF endpoint configured — SMS charging disabled")
	}

	// Optional Nudm_UECM integration — the SMSF registers its serving
	// role at the UDM per SMS activation (TS 29.503 §5.3.2.2.5) and
	// removes it at deactivation (§5.3.2.4.5). Best-effort in the
	// handlers; absent endpoint ⇒ legacy behaviour byte-identical.
	if cfg.UDMEndpoint != "" {
		mcc, mnc := cfg.PLMNMcc, cfg.PLMNMnc
		if mcc == "" {
			mcc = "202"
		}
		if mnc == "" {
			mnc = "839"
		}
		udmCli, err := client.NewUDM(client.UDMConfig{
			Endpoint:       cfg.UDMEndpoint,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			SmsfInstanceID: cfg.NfInstanceId,
			MCC:            mcc,
			MNC:            mnc,
		})
		if err != nil {
			return nil, fmt.Errorf("smsf: udm client: %w", err)
		}
		handlers.WithUDM(udmCli)
	}

	// SM-transaction supervision (TS 24.011 TC1* / TR1N via the etcd
	// scheduler) — wired only when etcd AND the AMF deliverer are
	// configured; a nil leader ⇒ timers disabled and the SBI handlers
	// keep the fire-and-forget behaviour.
	//
	// scheduler.OnFire needs the smtx.Dispatcher to call back into
	// for the expiry events; the dispatcher needs the scheduler to
	// arm timers. Break the cycle with a holder pointer captured by
	// the OnFire closure (same pattern as nf/amf/app.go).
	var (
		leaderCli *leader.Client
		sched     *scheduler.Scheduler
	)
	if len(cfg.Etcd.Endpoints) > 0 && amfCli != nil {
		leaderCli, err = leader.New(cfg.Etcd)
		if err != nil {
			return nil, fmt.Errorf("smsf: leader: %w", err)
		}
		prefix := cfg.SchedulerPrefix
		if prefix == "" {
			prefix = "/mmt/smsf/timers/"
		}
		holder := new(*smtx.Dispatcher)
		sched, err = scheduler.New(scheduler.Config{
			Leader:           leaderCli,
			Prefix:           prefix,
			Tick:             config.OperatorDuration("NF_SCHEDULER_TICK"),
			FireTimeout:      config.OperatorDuration("SCHEDULER_SHORT_FIRE_TIMEOUT"),
			OperationTimeout: config.OperatorDuration("SCHEDULER_OPERATION_TIMEOUT"),
			LeaderRetry:      config.OperatorDuration("SCHEDULER_LEADER_RETRY"),
			OnFire: func(ctx context.Context, entityKey string, ev fsm.Event) {
				if h := *holder; h != nil {
					h.OnTimerExpired(ctx, entityKey, ev)
				}
			},
		})
		if err != nil {
			return nil, fmt.Errorf("smsf: scheduler: %w", err)
		}
		tx, err := smtx.New(smtx.Config{
			State:     st,
			Scheduler: sched,
			Deliver:   amfCli.DeliverSMS,
			Logger:    log,
		})
		if err != nil {
			return nil, fmt.Errorf("smsf: sm-transaction dispatcher: %w", err)
		}
		*holder = tx
		handlers.WithTransactions(tx)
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
	sat := saturation.NewNF("smsf", 0)
	sbiRouter.Use(sat.Middleware())
	sbiRouter.Mount("/nsmsf-sms/v2", server.Router(handlers))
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
		"SMSF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "nsmsf-sms-0",
			ServiceName:       "nsmsf-sms",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v2", ApiFullVersion: "2.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("smsf: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	mgr.Register(st)
	if leaderCli != nil {
		mgr.Register(leaderCli)
	}
	if sched != nil {
		mgr.Register(sched)
	}
	if chfCli != nil {
		mgr.Register(chfCli)
	}
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbi)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{mgr: mgr, id: cfg.NfInstanceId, st: st, sbi: sbi, probe: probe, metric: metric}, nil
}

func (a *App) SBIAddr() string               { return a.sbi.Addr() }
func (a *App) ProbeAddr() string             { return a.probe.Addr() }
func (a *App) MetricsAddr() string           { return a.metric.Addr() }
func (a *App) NfInstanceId() uuid.UUID       { return a.id }
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// NewWithDepsAMF is NewWithDeps plus an AMF endpoint, enabling MT
// delivery.
func NewWithDepsAMF(udsfEndpoint, amfEndpoint, sbiAddr, probeAddr, metricsAddr string) (*App, error) {
	return New(Config{
		AMFEndpoint: amfEndpoint,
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

// MustNewFromEnv is the cmd/smsf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("smsf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("smsf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("smsf: build app: %w", err))
	}
	return app
}
