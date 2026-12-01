// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n3iwf

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/handler"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ipool"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/n2"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/userplane"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// Config carries the N3IWF binary's deployment configuration.
//
// The N3IWF is a Pattern-A (stateful-by-nature) gateway: its IKEv2/
// IPsec Security Associations and the per-UE ESP↔GTP-U bridges are
// pod-local cryptographic state held in ctx.Manager, persisted
// nowhere — exactly like the UPF's fast-path session table (see
// nf/upf/DESIGN.md §4). There is therefore no UDSF/Postgres wiring
// here; on restart the N3IWF comes up empty and UEs re-run IKE_AUTH.
type Config struct {
	// N3IWFIP is the N3IWF's advertised public identity — the IDr
	// sent in IKE_AUTH (TS 24.502 §7.3.2.1, "the IP address or the
	// FQDN of the N3IWF"). "" falls back to "n3iwf.local". In K8s
	// this is the external LoadBalancer VIP or FQDN, which the pod
	// cannot itself bind — hence BindIP is separate.
	N3IWFIP string

	// BindIP is the local interface the NWu UDP sockets bind to.
	// "" / "0.0.0.0" binds all interfaces (the usual pod case, where
	// the external VIP is delivered by the LoadBalancer). Defaults to
	// N3IWFIP for single-host / bare-metal runs where they coincide.
	BindIP string

	// IKEPort / IKENATPort are the NWu UDP ports (RFC 7296 §2.4 /
	// §3.1). IKEPort defaults to 500; IKENATPort defaults to 4500 and
	// enabling it also binds N3 GTP-U on UDP/2152 (TS 29.281 §4.4.2).
	IKEPort    int
	IKENATPort int

	// InnerIPPool is the CIDR the N3IWF assigns UE inner IPs from in
	// CP(CFG_REPLY) on IKE_AUTH success (TS 24.502 §7.3.2.2). Empty
	// leaves CP omitted but keeps the IKE state machine working.
	InnerIPPool string

	// AMFAddr is the AMF's N2/SCTP endpoint (host:38412). "" runs the
	// N3IWF IKE-only, with no N2 bridge — the handler still completes
	// IKE_SA_INIT + emits EAP-Request/5G-Start but cannot forward
	// NAS. NG Setup runs on dial.
	AMFAddr string

	// NG Setup parameters (TS 38.413 §9.2.6.1). PLMNID/TAC are hex
	// (6 digits each); N3IWFID is 16-bit; SupportedNSSAI is a
	// comma-separated list of "SST" or "SST:SD" hex entries.
	PLMNID         string
	TAC            string
	N3IWFID        int
	SupportedNSSAI string

	ProbeAddr   string
	MetricsAddr string
}

// ConfigFromEnv reads N3IWF config:
//
//	N3IWF_IP               advertised public identity (IDr); "" = n3iwf.local
//	N3IWF_BIND_IP          local NWu bind IP; default N3IWF_IP; "" = all-ifaces
//	N3IWF_IKE_PORT         default 500
//	N3IWF_IKE_NAT_PORT     default 4500 (also binds N3 GTP-U udp/2152)
//	N3IWF_INNER_IP_POOL    UE inner-IP CIDR; "" disables CP assignment
//	N3IWF_AMF_ADDR         AMF N2/SCTP host:38412; "" = IKE-only
//	N3IWF_PLMN_ID          6 hex digits (BCD MCC+MNC); required if AMF set
//	N3IWF_TAC              6 hex digits; required if AMF set
//	N3IWF_ID               16-bit N3IWF id; required if AMF set
//	N3IWF_SUPPORTED_NSSAI  e.g. "01,01:000001"; required if AMF set
//	N3IWF_PROBE_ADDR       default ":8081"
//	N3IWF_METRICS_ADDR     default ":9090"
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.N3IWFIP = config.String("N3IWF_IP", "")
	cfg.BindIP = config.String("N3IWF_BIND_IP", cfg.N3IWFIP)

	ikePort, err := config.Int("N3IWF_IKE_PORT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.IKEPort = ikePort
	natPort, err := config.Int("N3IWF_IKE_NAT_PORT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.IKENATPort = natPort

	cfg.InnerIPPool = config.String("N3IWF_INNER_IP_POOL", "")
	cfg.AMFAddr = config.String("N3IWF_AMF_ADDR", "")
	cfg.PLMNID = config.String("N3IWF_PLMN_ID", "")
	cfg.TAC = config.String("N3IWF_TAC", "")
	n3id, err := config.Int("N3IWF_ID", 0)
	if err != nil {
		return cfg, err
	}
	cfg.N3IWFID = n3id
	cfg.SupportedNSSAI = config.String("N3IWF_SUPPORTED_NSSAI", "")
	cfg.ProbeAddr = config.String("N3IWF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("N3IWF_METRICS_ADDR", "")
	return cfg, nil
}

// App is a built-but-not-started N3IWF.
type App struct {
	mgr    *lifecycle.Manager
	nwu    *transportComponent
	probe  *httpComponent
	metric *httpComponent
}

// New constructs the App: it wires the IKE handler, the optional
// inner-IP pool, the optional N2/AMF bridge (dialed here so the pod
// fails fast on a misconfigured AMF while still tolerating an AMF
// that is merely not up yet), and binds the NWu UDP sockets.
func New(cfg Config) (*App, error) {
	log := slog.Default()

	identity := cfg.N3IWFIP
	if identity == "" {
		identity = "n3iwf.local"
	}

	// IKE handler on the process-wide context manager (pod-local SA
	// store) + user-plane registry (ESP↔GTP-U bridge index).
	h := handler.New(ctx.Default, identity)
	registry := userplane.NewRegistry()
	h.SetRegistry(registry)

	if cfg.InnerIPPool != "" {
		pool, err := ipool.New(cfg.InnerIPPool)
		if err != nil {
			log.Warn("n3iwf: inner_ip_pool invalid — UE inner-IP assignment disabled",
				"pool", cfg.InnerIPPool, "err", err)
		} else {
			h.SetInnerIPPool(pool)
			log.Info("n3iwf: inner-IP pool ready",
				"cidr", cfg.InnerIPPool, "capacity", pool.Capacity(), "gateway", pool.Gateway())
		}
	}

	// Optional N2/AMF bridge. Built here so a bad NG Setup config is
	// a startup error; a live-but-unreachable AMF only warns (the
	// N3IWF still serves IKE). The manager owns its recv goroutine
	// and is torn down via Close in the transport component's Stop.
	var n2mgr *n2.Manager
	if cfg.AMFAddr != "" {
		ng, err := buildNGSetup(cfg)
		if err != nil {
			return nil, fmt.Errorf("n3iwf: N2 NG Setup config invalid: %w", err)
		}
		mgr, err := n2.NewManager(context.Background(), n2.ManagerConfig{
			Dial:    n2.DialConfig{AMFAddr: cfg.AMFAddr, LocalIP: cfg.N3IWFIP},
			NGSetup: ng,
		})
		if err != nil {
			log.Warn("n3iwf: N2 dial / NG Setup failed — IKE comes up without AMF bridge",
				"amf", cfg.AMFAddr, "err", err)
		} else {
			n2mgr = mgr
			h.SetBridge(n2.NewBridgeAdapter(mgr))
			log.Info("n3iwf: N2 Manager up — handler bridge wired", "amf", cfg.AMFAddr)
		}
	}

	// Bind the NWu sockets now (fail fast on a port clash). Enabling
	// NAT-T also binds N3 GTP-U (udp/2152).
	t, err := Listen(ListenConfig{
		IP:        cfg.BindIP,
		IKEPort:   cfg.IKEPort,
		NATPort:   cfg.IKENATPort,
		EnableNAT: cfg.IKENATPort > 0,
		EnableN3:  cfg.IKENATPort > 0,
		N3Port:    2152,
		Handler:   h,
		Registry:  registry,
	})
	if err != nil {
		if n2mgr != nil {
			_ = n2mgr.Close()
		}
		return nil, fmt.Errorf("n3iwf: NWu listen: %w", err)
	}
	nwu := &transportComponent{t: t, n2: n2mgr, log: log, identity: identity, cfg: cfg}

	// Probe + metrics surface (TCP), so the pod matches the common NF
	// health/metrics contract even though the data path is UDP.
	healthReg := health.New()
	healthReg.Register("nwu", nwu.check)
	metricsReg := metrics.New()

	probeRouter := chi.NewRouter()
	probeRouter.Method("GET", "/healthz", health.LiveHandler())
	probeRouter.Method("GET", "/readyz", healthReg.ReadyHandler())
	// The N3IWF terminates NWu/IPsec, not SBI, so it gets the process
	// sources only — see saturation.NewProcessNF.
	probeRouter.Method("GET", "/saturation", saturation.NewProcessNF("n3iwf").Handler())
	probeRouter.Mount("/debug/log", logger.DebugHandler())
	probe, err := newHTTPComponent("probe", cfg.ProbeAddr, probeRouter, log)
	if err != nil {
		nwu.close()
		return nil, err
	}
	metricsRouter := chi.NewRouter()
	metricsRouter.Method("GET", "/metrics", metricsReg.Handler())
	metric, err := newHTTPComponent("metrics", cfg.MetricsAddr, metricsRouter, log)
	if err != nil {
		nwu.close()
		_ = probe.Stop(context.Background())
		return nil, err
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	mgr.Register(nwu)
	mgr.Register(probe)
	mgr.Register(metric)

	return &App{mgr: mgr, nwu: nwu, probe: probe, metric: metric}, nil
}

// ProbeAddr returns the resolved probe endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// NWuAddrs returns the bound IKE (and, when NAT-T is enabled, NAT-T
// and N3) UDP addresses — handy for tests that dialed port 0.
func (a *App) NWuAddrs() (ike, nat, n3 string) { return a.nwu.t.Addrs() }

// Run blocks until ctx is canceled or a signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// MustNewFromEnv is the cmd/n3iwf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("n3iwf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("n3iwf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("n3iwf: build app: %w", err))
	}
	return app
}

// transportComponent adapts the NWu Transport (+ its optional N2
// manager) to the lifecycle.Component contract.
type transportComponent struct {
	t        *Transport
	n2       *n2.Manager
	log      *slog.Logger
	identity string
	cfg      Config

	mu      sync.Mutex
	started bool
	stopped bool
}

func (c *transportComponent) Name() string { return "nwu" }

func (c *transportComponent) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started {
		return errors.New("n3iwf: nwu Start called twice")
	}
	c.started = true
	go func() {
		if err := c.t.Serve(ctx); err != nil {
			c.log.Error("n3iwf: NWu transport exited", "err", err)
		}
	}()
	c.log.Info("n3iwf: up",
		"ip", c.cfg.N3IWFIP, "ike_port", c.cfg.IKEPort, "nat_port", c.cfg.IKENATPort,
		"id", c.identity, "amf_bridge", c.n2 != nil)
	return nil
}

func (c *transportComponent) Stop(_ context.Context) error {
	c.close()
	return nil
}

// close tears down the UDP sockets and the N2 manager. Idempotent.
func (c *transportComponent) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return
	}
	c.stopped = true
	c.t.Close()
	if c.n2 != nil {
		_ = c.n2.Close()
	}
}

// check reports readiness: the NWu sockets are bound (always true once
// New succeeds); when an AMF is configured, readiness also requires the
// N2 bridge to be up.
func (c *transportComponent) check(context.Context) error {
	if c.cfg.AMFAddr != "" && c.n2 == nil {
		return errors.New("n3iwf: N2/AMF bridge not established")
	}
	return nil
}

// buildNGSetup turns the operator-supplied config strings into an
// n2.NGSetupConfig. Validates PLMN/TAC are even-length hex and the
// SupportedNSSAI string parses as 1+ slice IDs (TS 38.413 §9.2.6.1).
func buildNGSetup(cfg Config) (*n2.NGSetupConfig, error) {
	plmn, err := hexBytes(cfg.PLMNID)
	if err != nil || len(plmn) != 3 {
		return nil, errors.New("plmn_id must be 6 hex octets BCD-encoded MCC+MNC (TS 23.003 §2.3)")
	}
	tac, err := hexBytes(cfg.TAC)
	if err != nil || len(tac) != 3 {
		return nil, errors.New("tac must be 6 hex octets (TS 38.413 §9.3.3.10)")
	}
	if cfg.N3IWFID < 0 || cfg.N3IWFID > 0xFFFF {
		return nil, errors.New("n3iwf_id must be 16-bit (0..65535, TS 38.413 §9.3.1.5)")
	}
	var nssai []n2.SNSSAI
	for _, s := range strings.Split(cfg.SupportedNSSAI, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		parts := strings.SplitN(s, ":", 2)
		sst, err := hexBytes(parts[0])
		if err != nil || len(sst) != 1 {
			return nil, errors.New("supported_nssai SST must be 2 hex digits per entry")
		}
		entry := n2.SNSSAI{SST: sst[0]}
		if len(parts) == 2 {
			sd, err := hexBytes(parts[1])
			if err != nil || len(sd) != 3 {
				return nil, errors.New("supported_nssai SD must be 6 hex digits when present")
			}
			entry.SD = sd
		}
		nssai = append(nssai, entry)
	}
	if len(nssai) == 0 {
		return nil, errors.New("supported_nssai must list at least one slice (TS 38.413 §9.2.6.1)")
	}
	return &n2.NGSetupConfig{
		PLMNID:           plmn,
		N3IWFID:          uint16(cfg.N3IWFID),
		Name:             "n3iwf-" + cfg.N3IWFIP,
		TACs:             [][]byte{tac},
		SupportedSNSSAIs: nssai,
	}, nil
}

func hexBytes(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty")
	}
	return hex.DecodeString(s)
}
