// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/dnaaa"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/ipam"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/upfpool"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/db/migrate"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
	"github.com/makemytechnology/mmt-studio-core/platform/membership"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/health"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/scheduler"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"github.com/makemytechnology/mmt-studio-core/platform/timerwheel"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Config carries the SMF binary's deployment configuration.
type Config struct {
	DB   db.Config
	UDSF state.Config

	// Etcd enables the leader-elected persistent scheduler — the
	// substrate for the network-side timers (T3591/T3592 N1 command
	// supervision, PFCP heartbeat). Empty Endpoints ⇒ timers
	// disabled, same posture as the AMF without etcd.
	Etcd leader.Config
	// SchedulerPrefix — etcd key prefix for the persistent timers.
	// Defaults to "/mmt/smf/timers/".
	SchedulerPrefix string

	// TimerSubstrate selects where the N1 supervision timers live:
	//
	//	"etcd"  (default) the leader-elected platform/scheduler
	//	"wheel"           the sharded platform/timerwheel, durable in
	//	                  the UDSF
	//
	// WHY THERE IS A CHOICE. Every armed timer in the etcd scheduler is
	// a Raft write with an fsync — a ceiling of thousands per second
	// that no instance size moves, because the cost is a consensus
	// round trip and a disk barrier. These timers are PER PROCEDURE, so
	// at 500M subscribers the periodic-registration timer alone is
	// ~108,000 arm/disarm pairs per second. It is also the SAME etcd
	// the AMF Set leases pointers from, so timer load would take AMF
	// identity down with it.
	//
	// Timers need durability and partitioning, not consensus. The wheel
	// gives both: sharded in-process heaps, with the deadline in the
	// UDSF (already sharded by SUPI, so a UE's timers sit on the same
	// shard as its context).
	//
	// Default stays "etcd" until the wheel has a live rung behind it —
	// this is a correctness-critical substrate and the ladder, not a
	// config default, is what should promote it. See
	// docs/ARCHITECTURE-AT-500M.md §3.3.
	TimerSubstrate string

	// TimerOwnership selects who decides which replica fires a given
	// wheel shard. Only consulted when TimerSubstrate is "wheel".
	//
	//	"local"      (default) every replica fires the timers it armed
	//	"membership" shards are assigned across the replica set by
	//	             platform/membership, and a replica reloads what it
	//	             inherits on every membership change
	//
	// WHY "local" IS STILL THE DEFAULT. An SMF arms supervision timers
	// for SM contexts it is currently serving, so the replica that
	// armed one is normally the right one to fire it — ownership is
	// implicit in the traffic split. What "local" cannot do is fire a
	// timer whose armer died: the durable record survives, but nobody
	// takes the shard, so it expires late (on the next restart) rather
	// than on time.
	//
	// "membership" closes that: a dead replica's lease expires, its
	// peers recompute the map, and whoever inherits the shard reloads
	// its deadlines from the UDSF. It costs an etcd registration per
	// pod at MEMBERSHIP rate — a handful of writes per day — which is
	// the workload etcd is actually good at, and is why the timer path
	// itself still never touches it.
	TimerOwnership string

	// InstanceID identifies this replica within its set. Defaults to
	// POD_NAME, then HOSTNAME. It must be unique and stable: two
	// replicas sharing one would each compute that they own the
	// other's shards, which is the double-fire this design exists to
	// prevent.
	InstanceID string

	// UECIDR is the UE address pool (TS 23.501 §5.8.2.2). IPv4 hands
	// out one address per session; IPv6 hands out a PREFIX per session
	// (§5.8.2.2.2 — the UE forms its own interface identifier), so
	// "2001:db8:a000::/48" is 65,536 sessions of /64.
	//
	// IPv4 is the near ceiling, not a preference: a /16 is 65,534
	// sessions and all of RFC1918 is 16.7M, so anything past the 100K
	// rung needs IPv6 or per-DNN overlapping realms. See
	// docs/SCALE-CEILINGS.md.
	UECIDR string

	// UEPrefixLen overrides the per-UE prefix length. 0 picks the
	// family default: 32 for IPv4 (one address), 64 for IPv6 (what
	// SLAAC requires). Set it only for a deployment that hands out
	// something other than a /64 — e.g. /128 single addresses.
	UEPrefixLen int
	// DefaultQFI is the operator-selected QFI for the default QoS flow.
	// It is required configuration because the same value must be carried
	// consistently in NAS, NGAP, PFCP and every N3 PDU Session Container.
	DefaultQFI uint8
	// UPFN4Addr is the UPF's PFCP endpoint (host:8805).
	UPFN4Addr string
	// UPFDiscovery selects the UPF fleet mode (Phase 2): "nrf"
	// discovers ALL registered UPFs from the NRF and selects an
	// anchor per session (DNN/S-NSSAI + priority + round-robin);
	// empty keeps the single static UPFN4Addr anchor byte-identical.
	UPFDiscovery string
	// N4NodeID is this SMF's PFCP node identity (IPv4 or FQDN).
	N4NodeID string
	// LocalPSAs are the per-DNAI local PDU Session Anchors for ULCL
	// insertion (TS 23.501 §5.6.4.2 / TS 23.548 §4.3 session
	// breakout): DNAI → local UPF N4 endpoint + local N6 network
	// instance. Empty (default) disables ULCL — every session stays
	// single-anchor, byte-identical to the legacy flow.
	LocalPSAs []LocalPSAConfig

	// IMSPCSCF maps an IMS/MCX DNN to its P-CSCF IPv4 addresses,
	// advertised to the UE in the establishment ePCO for P-CSCF
	// discovery (TS 23.501 §5.16.3.10). Empty (default) leaves ePCO
	// emission off — establishments stay byte-identical.
	IMSPCSCF map[string][]netip.Addr

	// PCFEndpoint / AMFCommEndpoint are used only in explicit static
	// routing mode. When NRFEndpoint is set, every producer is selected
	// through NRF-based direct communication (TS 23.501 Annex E Model B).
	PCFEndpoint string
	// UDMEndpoint is the static UDM base URL for the Nudm_SDM
	// subscription-data fetch in static routing mode.
	UDMEndpoint string
	// NSACFEndpoint is the static NSACF base URL for Nnsacf_NSAC
	// PDU-session admission in static routing mode.
	NSACFEndpoint string
	// CHFEndpoint is the static CHF base URL; in NRF mode CHF is selected
	// only from the NRF candidate set.
	CHFEndpoint     string
	AMFCommEndpoint string

	// SecondaryAuthDNNs lists the DNNs whose PDU-session
	// establishment requires DN-AAA secondary authentication
	// (TS 23.502 §4.3.2.3, TS 33.501 §11.1). Empty (default) keeps
	// every establishment on the legacy flow, byte-identical.
	SecondaryAuthDNNs []string
	// DNAAAEndpoint is the DN-AAA adapter base URL (internal/dnaaa —
	// a documented HTTP/JSON stand-in for the TS 29.561 RADIUS/
	// Diameter leg). Required when SecondaryAuthDNNs is non-empty.
	DNAAAEndpoint string

	NfInstanceId uuid.UUID
	SBIAddr      string
	ProbeAddr    string
	MetricsAddr  string

	// NotificationBase is this SMF's own externally-reachable base
	// URL, used for callback URIs handed to peers. Defaults to the
	// advertised FQDN.
	NotificationBase string

	// ReportPccRuleOutcome enables the SMF→PCF PCC-rule outcome report
	// (TS 29.512 §4.2.4 ruleReports) after the gNB answers a QoS-flow
	// modification. Off by default (byte-identical legacy folding).
	ReportPccRuleOutcome bool

	NRFEndpoint    string
	AdvertisedFQDN string
}

// LocalPSAConfig is one configured local PDU Session Anchor (ULCL
// target — TS 23.501 §5.6.4.2).
type LocalPSAConfig struct {
	// DNAI identifies the local access to the DN (TS 23.501 §5.6.7).
	DNAI string
	// N4Addr is the local UPF's PFCP endpoint (host:8805).
	N4Addr string
	// NetworkInstance is the local DN's N6 network instance; empty
	// falls back to the session's DNN.
	NetworkInstance string
}

// parseLocalPSAs parses SMF_LOCAL_PSAS: semicolon-separated entries,
// each "dnai|n4addr[|networkInstance]".
func parseLocalPSAs(s string) ([]LocalPSAConfig, error) {
	var out []LocalPSAConfig
	for _, item := range strings.Split(s, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.Split(item, "|")
		if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("smf: SMF_LOCAL_PSAS entry %q: want dnai|n4addr[|networkInstance]", item)
		}
		pc := LocalPSAConfig{DNAI: strings.TrimSpace(parts[0]), N4Addr: strings.TrimSpace(parts[1])}
		if len(parts) == 3 {
			pc.NetworkInstance = strings.TrimSpace(parts[2])
		}
		out = append(out, pc)
	}
	return out, nil
}

// ConfigFromEnv reads SMF config:
//
//	PG_DSN (and friends)     from platform/db.ConfigFromEnv
//	UDSF_ENDPOINT            required — http(s):// base URL of the UDSF
//	SMF_UE_CIDR              required — operator UE address pool
//	SMF_UPF_N4_ADDR          required — UPF PFCP endpoint host:8805
//	SMF_N4_NODE_ID           default = SMF_ADVERTISED_FQDN
//	SMF_PCF_ENDPOINT         static PCF base URL (NRF discovery overrides)
//	SMF_AMF_COMM_ENDPOINT    static AMF base URL (NRF discovery overrides)
//	SMF_SBI_ADDR             default ":8080"
//	SMF_PROBE_ADDR           default ":8081"
//	SMF_METRICS_ADDR         default ":9090"
//	SMF_NOTIFICATION_BASE    default "http://" + SMF_ADVERTISED_FQDN + ":8080"
//	SMF_REPORT_PCC_RULE_OUTCOME  default false — when true the SMF reports
//	                         PCC-rule enforcement outcomes to the PCF
//	                         (TS 29.512 §4.2.4 ruleReports) after the gNB
//	                         answers a QoS-flow modification
//	SMF_NRF_ENDPOINT         optional — NRF base URL; empty skips registration
//	SMF_ADVERTISED_FQDN      required when NRF registration is enabled
//	SMF_INSTANCE_ID          optional — fixed NF instance UUID
//	ETCD_ENDPOINTS           optional — enables the persistent timer
//	                         scheduler (T3590/T3591/T3592, PFCP heartbeat)
//	SMF_SCHEDULER_PREFIX     default "/mmt/smf/timers/"
//	SMF_IMS_PCSCF            optional — per-DNN P-CSCF IPv4 addresses for
//	                         the establishment ePCO (P-CSCF discovery,
//	                         TS 23.501 §5.16.3.10); "dnn=ip[,ip];dnn2=ip"
//	SMF_SECONDARY_AUTH_DNNS  optional — comma-separated DNNs requiring
//	                         DN-AAA secondary authentication
//	SMF_DNAAA_ENDPOINT       DN-AAA adapter base URL (required when
//	                         SMF_SECONDARY_AUTH_DNNS is set)
//	SMF_LOCAL_PSAS           optional — per-DNAI local PSAs for ULCL
//	                         insertion (TS 23.501 §5.6.4.2), semicolon-
//	                         separated "dnai|n4addr[|networkInstance]"
func ConfigFromEnv() (Config, error) {
	var cfg Config
	dbCfg, err := db.ConfigFromEnv()
	if err != nil {
		return cfg, err
	}
	cfg.DB = dbCfg

	cfg.UDSF.Endpoint = config.MustString("UDSF_ENDPOINT")
	cfg.UDSF.APIVersion = config.OperatorString("UDSF_API_VERSION")
	cfg.UDSF.RequestTimeout = config.OperatorDuration("UDSF_REQUEST_TIMEOUT")
	cfg.UDSF.DialTimeout = config.OperatorDuration("UDSF_DIAL_TIMEOUT")
	cfg.UDSF.IdleConnTimeout = config.OperatorDuration("UDSF_IDLE_CONN_TIMEOUT")

	cfg.UECIDR = config.MustString("SMF_UE_CIDR")
	pl, err := config.Int("SMF_UE_PREFIX_LEN", 0)
	if err != nil {
		return cfg, err
	}
	cfg.UEPrefixLen = pl
	defaultQFI, err := config.Int("SMF_DEFAULT_QFI", 0)
	if err != nil {
		return cfg, err
	}
	if defaultQFI < 1 || defaultQFI > 63 {
		return cfg, fmt.Errorf("smf: SMF_DEFAULT_QFI is required and must be in 1..63")
	}
	cfg.DefaultQFI = uint8(defaultQFI)
	cfg.UPFN4Addr = config.MustString("SMF_UPF_N4_ADDR")
	cfg.UPFDiscovery = config.String("SMF_UPF_DISCOVERY", "")
	cfg.PCFEndpoint = config.String("SMF_PCF_ENDPOINT", "")
	cfg.CHFEndpoint = config.String("SMF_CHF_ENDPOINT", "")
	cfg.UDMEndpoint = config.String("SMF_UDM_ENDPOINT", "")
	cfg.NSACFEndpoint = config.String("SMF_NSACF_ENDPOINT", "")
	cfg.AMFCommEndpoint = config.String("SMF_AMF_COMM_ENDPOINT", "")
	cfg.SBIAddr = config.MustString("SMF_SBI_ADDR")
	cfg.ProbeAddr = config.MustString("SMF_PROBE_ADDR")
	cfg.MetricsAddr = config.MustString("SMF_METRICS_ADDR")
	cfg.NRFEndpoint = config.String("SMF_NRF_ENDPOINT", "")
	cfg.AdvertisedFQDN = config.MustString("SMF_ADVERTISED_FQDN")
	cfg.N4NodeID = config.MustString("SMF_N4_NODE_ID")
	cfg.NotificationBase = config.MustString("SMF_NOTIFICATION_BASE")
	reportOutcome, err := config.Bool("SMF_REPORT_PCC_RULE_OUTCOME", false)
	if err != nil {
		return cfg, err
	}
	cfg.ReportPccRuleOutcome = reportOutcome
	if idStr := config.String("SMF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("smf: invalid SMF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	}
	if eps := strings.TrimSpace(config.String("ETCD_ENDPOINTS", "")); eps != "" {
		etcdCfg, err := leader.ConfigFromEnv()
		if err != nil {
			return cfg, fmt.Errorf("smf: etcd config: %w", err)
		}
		cfg.Etcd = etcdCfg
	}
	cfg.SchedulerPrefix = config.String("SMF_SCHEDULER_PREFIX", "")
	cfg.TimerSubstrate = config.String("SMF_TIMER_SUBSTRATE", "")
	cfg.TimerOwnership = config.String("SMF_TIMER_OWNERSHIP", "")
	cfg.InstanceID = config.String("POD_NAME", "")
	if cfg.InstanceID == "" {
		cfg.InstanceID = config.String("HOSTNAME", "")
	}
	if dnns := strings.TrimSpace(config.String("SMF_SECONDARY_AUTH_DNNS", "")); dnns != "" {
		for _, d := range strings.Split(dnns, ",") {
			if d = strings.TrimSpace(d); d != "" {
				cfg.SecondaryAuthDNNs = append(cfg.SecondaryAuthDNNs, d)
			}
		}
	}
	cfg.DNAAAEndpoint = config.String("SMF_DNAAA_ENDPOINT", "")
	if psas := strings.TrimSpace(config.String("SMF_LOCAL_PSAS", "")); psas != "" {
		parsed, err := parseLocalPSAs(psas)
		if err != nil {
			return cfg, err
		}
		cfg.LocalPSAs = parsed
	}
	if pcscf := strings.TrimSpace(config.String("SMF_IMS_PCSCF", "")); pcscf != "" {
		parsed, err := parseIMSPCSCF(pcscf)
		if err != nil {
			return cfg, err
		}
		cfg.IMSPCSCF = parsed
	}
	return cfg, nil
}

// parseIMSPCSCF parses SMF_IMS_PCSCF: semicolon-separated entries,
// each "dnn=ip[,ip...]", into a DNN → []P-CSCF IPv4 map for the
// establishment ePCO (P-CSCF discovery, TS 23.501 §5.16.3.10).
func parseIMSPCSCF(s string) (map[string][]netip.Addr, error) {
	out := map[string][]netip.Addr{}
	for _, item := range strings.Split(s, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		eq := strings.Index(item, "=")
		if eq <= 0 {
			return nil, fmt.Errorf("smf: SMF_IMS_PCSCF entry %q: want dnn=ip[,ip...]", item)
		}
		dnn := strings.TrimSpace(item[:eq])
		var addrs []netip.Addr
		for _, ipStr := range strings.Split(item[eq+1:], ",") {
			ipStr = strings.TrimSpace(ipStr)
			if ipStr == "" {
				continue
			}
			a, err := netip.ParseAddr(ipStr)
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("smf: SMF_IMS_PCSCF %q: %q is not an IPv4 address", dnn, ipStr)
			}
			addrs = append(addrs, a)
		}
		if len(addrs) > 0 {
			out[dnn] = addrs
		}
	}
	return out, nil
}

// App is a built-but-not-started SMF.
type App struct {
	mgr    *lifecycle.Manager
	id     uuid.UUID
	sbi    *httpComponent
	probe  *httpComponent
	metric *httpComponent
}

// New constructs the App.
// errNoUPFAnchorUp is the SMF's readiness failure when no UPF anchor
// has a live PFCP association. Distinct from "the UPF did not answer a
// probe": this reports the association state the heartbeat supervisor
// already decided, not a fresh network exchange.
var errNoUPFAnchorUp = errors.New("smf: no UPF anchor has a live N4 association")

// poolWarmTimeout bounds one anchor's warm, INCLUDING the wait for the
// database to come up. Seeding a /12 free-list is ~1M rows, so the
// budget is generous by design: the goroutine is detached from every
// request, and the only cost of it running long is a goroutine.
var poolWarmTimeout = config.OperatorDuration("SMF_POOL_WARM_TIMEOUT")

// dbWarmPoll is how often waitForDB re-checks. The pool opens once,
// milliseconds after construction, so this only ever costs a few ticks.
var dbWarmPoll = config.OperatorDuration("SMF_DB_WARM_POLL_INTERVAL")

// waitForDB blocks until the pgx pool is open, ctx expires, or the
// pool reports a hard failure.
//
// This exists because pool readiness is not observable through the
// ipam.Allocator: its poolFn returns nil both before Start and after
// Stop, which the allocator reports as an ordinary error. Polling the
// db.Pool directly asks the component that actually knows.
func waitForDB(ctx context.Context, p *db.Pool) error {
	t := time.NewTicker(dbWarmPoll)
	defer t.Stop()
	for {
		if p.Pool() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func New(cfg Config) (*App, error) {
	if cfg.DefaultQFI < 1 || cfg.DefaultQFI > 63 {
		return nil, fmt.Errorf("smf: DefaultQFI must be configured in 1..63")
	}
	if cfg.NfInstanceId == uuid.Nil {
		cfg.NfInstanceId = uuid.New()
	}
	log := slog.Default()

	// NRF wiring. Static routing and NRF-based direct communication are
	// distinct deployment modes (TS 23.501 Annex E); a missing discovery
	// candidate must never redirect an operation to a static endpoint.
	pcfBase, amfBase, chfBase, udmBase, nsacfBase := cfg.PCFEndpoint, cfg.AMFCommEndpoint, cfg.CHFEndpoint, cfg.UDMEndpoint, cfg.NSACFEndpoint
	var nrfReg *nrfreg.Registrar
	// Per-request producer selection (TS 23.501 Annex E Model B).
	var smfPools []*nfpool.Pool
	var pcfPool, amfPool, chfPool, udmPool, nsacfPool *nfpool.Pool
	if cfg.NRFEndpoint != "" {
		nrfCli, err := nrfreg.New(nrfreg.Config{
			Endpoint:       cfg.NRFEndpoint,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		})
		if err != nil {
			return nil, fmt.Errorf("smf: nrf client: %w", err)
		}
		pcfBase, amfBase, chfBase, udmBase, nsacfBase = "", "", "", "", ""
		mkPool := func(target string) (*nfpool.Pool, error) {
			pl, pErr := nfpool.New(nfpool.Config{
				Target:   target,
				Discover: nrfCli.PoolDiscoverer(target, "SMF"),
				Logger:   log,
			})
			if pErr != nil {
				return nil, fmt.Errorf("smf: %s discovery pool: %w", target, pErr)
			}
			smfPools = append(smfPools, pl)
			return pl, nil
		}
		if pcfPool, err = mkPool("PCF"); err != nil {
			return nil, err
		}
		if amfPool, err = mkPool("AMF"); err != nil {
			return nil, err
		}
		if chfPool, err = mkPool("CHF"); err != nil {
			return nil, err
		}
		if udmPool, err = mkPool("UDM"); err != nil {
			return nil, err
		}
		if nsacfPool, err = mkPool("NSACF"); err != nil {
			return nil, err
		}
	}
	if pcfBase == "" && pcfPool == nil {
		return nil, errors.New("smf: no PCF endpoint (set SMF_PCF_ENDPOINT or SMF_NRF_ENDPOINT)")
	}
	if amfBase == "" && amfPool == nil {
		return nil, errors.New("smf: no AMF endpoint (set SMF_AMF_COMM_ENDPOINT or SMF_NRF_ENDPOINT)")
	}

	pool, err := db.New(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("smf: db pool: %w", err)
	}
	mig, err := migrate.New(migrate.Config{DSN: db.MigrateDSN()}, migrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("smf: migrations: %w", err)
	}

	st, err := state.New(cfg.UDSF)
	if err != nil {
		return nil, fmt.Errorf("smf: state client: %w", err)
	}

	// Request reliability is the client's TS 29.244 §6.4 loop
	// (timers.TPFCPRetransmit / timers.NPFCPRetries defaults).
	n4c, err := n4.New(n4.Config{
		UPFAddr: cfg.UPFN4Addr,
		NodeID:  cfg.N4NodeID,
		Logger:  log,
	})
	if err != nil {
		return nil, fmt.Errorf("smf: n4 client: %w", err)
	}

	// Optional etcd leader client — substrate for the persistent
	// timer scheduler (wired below once the handlers exist).
	var leaderCli *leader.Client
	if len(cfg.Etcd.Endpoints) > 0 {
		leaderCli, err = leader.New(cfg.Etcd)
		if err != nil {
			return nil, fmt.Errorf("smf: leader: %w", err)
		}
	}

	pcfCli, err := client.NewPCF(client.PCFConfig{
		Endpoint:        pcfBase,
		RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
		IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		Logger:          log,
		NFPool:          pcfPool,
	})
	if err != nil {
		return nil, fmt.Errorf("smf: pcf client: %w", err)
	}
	amfCli, err := client.NewAMF(client.AMFConfig{
		Endpoint:        amfBase,
		RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
		IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
		Logger:          log,
		NFPool:          amfPool,
	})
	if err != nil {
		return nil, fmt.Errorf("smf: namf client: %w", err)
	}

	alloc, err := ipam.NewWithAllocBits(pool.Pool, cfg.UECIDR, cfg.UEPrefixLen)
	if err != nil {
		return nil, fmt.Errorf("smf: ipam: %w", err)
	}

	// Per-DNAI local PSA clients (ULCL insertion, TS 23.501 §5.6.4.2):
	// one PFCP client + association per configured local UPF.
	psaMap := map[string]server.LocalPSA{}
	psaClients := map[string]*n4.Client{}
	for _, pc := range cfg.LocalPSAs {
		if _, dup := psaMap[pc.DNAI]; dup {
			return nil, fmt.Errorf("smf: duplicate DNAI %q in SMF_LOCAL_PSAS", pc.DNAI)
		}
		psaCli, err := n4.New(n4.Config{
			UPFAddr:       pc.N4Addr,
			NodeID:        cfg.N4NodeID,
			ComponentName: "n4-pfcp[" + pc.DNAI + "]",
			Logger:        log,
		})
		if err != nil {
			return nil, fmt.Errorf("smf: local PSA n4 client (%s): %w", pc.N4Addr, err)
		}
		psaMap[pc.DNAI] = server.LocalPSA{
			DNAI:            pc.DNAI,
			N4Addr:          pc.N4Addr,
			NetworkInstance: pc.NetworkInstance,
			Client:          psaCli,
		}
		psaClients[pc.N4Addr] = psaCli
	}

	handlers := server.New(server.Config{
		NfInstanceId:         cfg.NfInstanceId,
		NotificationBase:     cfg.NotificationBase,
		N4Peer:               cfg.UPFN4Addr,
		DefaultQFI:           cfg.DefaultQFI,
		ReportPccRuleOutcome: cfg.ReportPccRuleOutcome,
	}, st, alloc, n4c, pcfCli, amfCli, log)
	if len(psaMap) > 0 {
		handlers.WithLocalPSAs(psaMap)
	}
	if len(cfg.IMSPCSCF) > 0 {
		handlers.WithIMSPCSCF(cfg.IMSPCSCF)
	}

	// UPF-initiated Session Report Requests (TS 29.244 §7.5.8) land on
	// the N4 client's socket; the Downlink Data Report sink triggers
	// the network-initiated Service Request (TS 23.502 §4.2.3.3).
	n4c.SetSessionReportHandler(handlers.HandleSessionReport)

	// UE-IP lease reconciliation. Renews the leases of the sessions this
	// SMF still owns (read from its own N4 session index) and returns
	// anything nobody renewed to the free list. Without it an allocation
	// lost ungracefully — SMF killed, UPF gone — is never reclaimed, and
	// under the free-list allocator that removes the address from the
	// pool PERMANENTLY (the 10k-cp rung left 3998 such rows behind from
	// one aborted run). Renew-then-reap, in that order, so an expired
	// lease always means "no SMF claims this", never "the timer won".
	go func() {
		tick := time.NewTicker(server.LeaseReconcileEvery)
		defer tick.Stop()
		for range tick.C {
			lctx, lcancel := context.WithTimeout(context.Background(), config.OperatorDuration("SMF_LEASE_RECONCILE_TIMEOUT"))
			handlers.ReconcileIPLeases(lctx)
			lcancel()
		}
	}()

	// UPF fleet (Phase 2): NRF-discovered active-active anchors. Each
	// discovered UPF profile (registered by cmd/upf with customInfo
	// {name, n4Addr, ueCidr, dnns, snssais}) becomes a fleet member
	// with its OWN N4 association and its OWN UE-IP allocator over its
	// disjoint carve-out. The refresh ticker picks up UPFs that
	// register later; anchors are only ever ADDED (an aged-out profile
	// stops receiving NEW sessions once re-registration heals it —
	// removal-on-age-out is the documented follow-on).
	var fleet *upfpool.Pool
	if cfg.UPFDiscovery == "nrf" && cfg.NRFEndpoint != "" {
		fleetCli, ferr := nrfreg.New(nrfreg.Config{
			Endpoint:       cfg.NRFEndpoint,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		})
		if ferr != nil {
			return nil, fmt.Errorf("smf: fleet nrf client: %w", ferr)
		}
		fleet = upfpool.New()
		handlers.WithFleet(fleet)
		strsOf := func(v any) []string {
			items, _ := v.([]any)
			out := make([]string, 0, len(items))
			for _, it := range items {
				if s, ok := it.(string); ok && s != "" {
					out = append(out, s)
				}
			}
			return out
		}
		refreshFleet := func(rctx context.Context) {
			profs, derr := fleetCli.DiscoverAll(rctx, "UPF", "SMF")
			if derr != nil {
				log.Warn("smf: UPF fleet discovery failed", "err", derr)
				return
			}
			for i := range profs {
				p := &profs[i]
				id := p.NfInstanceId.String()
				if fleet.Get(id) != nil {
					continue
				}
				n4addr, _ := p.CustomInfo["n4Addr"].(string)
				ueCidr, _ := p.CustomInfo["ueCidr"].(string)
				name, _ := p.CustomInfo["name"].(string)
				if n4addr == "" || ueCidr == "" {
					log.Warn("smf: UPF profile missing fleet customInfo — skipped",
						"nfInstanceId", id, "n4Addr", n4addr, "ueCidr", ueCidr)
					continue
				}
				fCli, cerr := n4.New(n4.Config{UPFAddr: n4addr, NodeID: cfg.N4NodeID, Logger: log})
				if cerr != nil {
					log.Warn("smf: fleet N4 client", "upf", name, "err", cerr)
					continue
				}
				fCli.SetSessionReportHandler(handlers.HandleSessionReport)
				// Start the client NOW: Start performs the TS 29.244
				// §6.2.6 PFCP Association Setup and launches the rx
				// loop — without it the anchor rejects every Session
				// Establishment ("no established association").
				if serr := fCli.Start(rctx); serr != nil {
					log.Warn("smf: fleet N4 association failed — anchor skipped this round",
						"upf", name, "n4", n4addr, "err", serr)
					continue
				}
				fAlloc, aerr := ipam.NewWithAllocBits(pool.Pool, ueCidr, cfg.UEPrefixLen)
				if aerr != nil {
					log.Warn("smf: fleet allocator", "upf", name, "cidr", ueCidr, "err", aerr)
					continue
				}
				if p.Priority == nil {
					log.Warn("smf: UPF profile missing required selection priority — skipped",
						"nfInstanceId", id)
					continue
				}
				prio := *p.Priority
				fleet.Put(&upfpool.UPF{
					ID:       id,
					Name:     name,
					N4Addr:   n4addr,
					UECIDR:   ueCidr,
					DNNs:     strsOf(p.CustomInfo["dnns"]),
					SNssais:  strsOf(p.CustomInfo["snssais"]),
					Priority: prio,
					Client:   fCli,
					Alloc:    fAlloc,
				})
				log.Info("smf: UPF fleet anchor added",
					"upf", name, "nfInstanceId", id, "n4", n4addr,
					"ueCidr", ueCidr, "prio", prio)

				// SEED THE ADDRESS POOL OFF THE CRITICAL PATH.
				//
				// Otherwise the first PDU session for this anchor pays to
				// seed the whole pool: at a /12 that is ~1M rows, and
				// measured leg timing put IPAM at 112ms mean with a tail
				// past EIGHT SECONDS. The AMF's ~5s client deadline turns
				// that tail into failed establishments for UEs whose only
				// mistake was arriving first.
				//
				// Idempotent (the smf_ip_pool marker short-circuits it) and
				// detached from any request, so re-running it as the NRF
				// re-advertises an anchor costs one indexed lookup. A
				// failure is logged and not fatal -- Allocate still seeds
				// lazily, so the cost reverts to latency on the first
				// session rather than to a broken anchor.
				// WAIT FOR THE DB BEFORE WARMING.
				//
				// The first refreshFleet runs during CONSTRUCTION, and
				// the pgx pool is opened later by lifecycle.Manager's
				// Start. So at this instant pool.Pool() is nil and Warm
				// returns "ipam: db pool not started" -- and because the
				// periodic refresh skips anchors already in the fleet,
				// that one failed attempt was the only attempt. The warm
				// silently never happened.
				//
				// Waiting here rather than moving the call after Start
				// keeps the warm attached to the anchor that needs it:
				// anchors arrive whenever the NRF advertises them, not
				// only at boot.
				go func(dnns []string, upfID string, al *ipam.Allocator) {
					wctx, wcancel := context.WithTimeout(context.Background(), poolWarmTimeout)
					defer wcancel()
					if err := waitForDB(wctx, pool); err != nil {
						log.Warn("smf: pool warm skipped; DB never came up",
							"upf", upfID, "err", err)
						return
					}
					for _, dnn := range dnns {
						if err := al.Warm(wctx, dnn, upfID); err != nil {
							log.Warn("smf: pool warm failed; first session will seed it",
								"upf", upfID, "dnn", dnn, "err", err)
						} else {
							log.Info("smf: address pool warmed", "upf", upfID, "dnn", dnn)
						}
					}
				}(strsOf(p.CustomInfo["dnns"]), id, fAlloc)
			}
		}
		ictx, icancel := context.WithTimeout(context.Background(), config.OperatorDuration("SMF_UPF_FLEET_REQUEST_TIMEOUT"))
		refreshFleet(ictx)
		icancel()
		go func() {
			tick := time.NewTicker(config.OperatorDuration("SMF_UPF_FLEET_REFRESH_INTERVAL"))
			defer tick.Stop()
			for range tick.C {
				rctx, rcancel := context.WithTimeout(context.Background(), config.OperatorDuration("SMF_UPF_FLEET_REQUEST_TIMEOUT"))
				refreshFleet(rctx)
				rcancel()
			}
		}()
		log.Info("smf: UPF fleet mode ON", "anchors", fleet.Len(),
			"refreshEvery", config.OperatorDuration("SMF_UPF_FLEET_REFRESH_INTERVAL"))
	}

	// Persistent timer scheduler (requires etcd). Fires route by
	// event type: SM-context supervision (T3591/T3592) goes to the
	// handlers, the PFCP heartbeat to the association supervisor.
	// The supervisor is built AFTER the scheduler (it arms through
	// it), so the OnFire closure reads it via a holder pointer —
	// same idiom as the AMF's gmm dispatcher wiring.
	var (
		sched     *scheduler.Scheduler
		wheel     *timerwheel.Wheel
		memberSet *membership.Set
		timers    server.TimerScheduler
		hbSups    map[string]*pfcpSupervisor
	)
	// Heartbeat fires route by entityKey (the supervised UPF's N4
	// endpoint): the anchor UPF plus one supervisor per local PSA.
	// Shared by both substrates — the dispatch is identical, only the
	// store underneath differs.
	hbHolder := new(map[string]*pfcpSupervisor)
	onFire := func(ctx context.Context, entityKey string, ev fsm.Event) {
		if ev.Type == eventPFCPHeartbeatDue {
			if s := (*hbHolder)[entityKey]; s != nil {
				s.onFire(ctx)
			}
			return
		}
		handlers.OnTimerExpired(ctx, entityKey, ev)
	}

	switch {
	case cfg.TimerSubstrate == "wheel":
		// The UDSF is required: without it the wheel is in-memory only
		// and a pod restart would silently drop every supervision
		// timer. Refuse rather than run in a shape nobody asked for.
		if st == nil {
			return nil, fmt.Errorf("smf: SMF_TIMER_SUBSTRATE=wheel needs the UDSF for durability")
		}
		var owner timerwheel.Owner
		if cfg.TimerOwnership == "membership" {
			if leaderCli == nil {
				return nil, fmt.Errorf("smf: SMF_TIMER_OWNERSHIP=membership needs ETCD_ENDPOINTS")
			}
			if cfg.InstanceID == "" {
				// Falling back to a generated ID would be worse than
				// refusing: it changes on restart, so the pod would
				// join as a new member every time and the set would
				// accumulate ghosts holding shards nobody serves.
				return nil, fmt.Errorf("smf: SMF_TIMER_OWNERSHIP=membership needs POD_NAME or HOSTNAME")
			}
			memberSet, err = membership.New(membership.Config{
				Client: leaderCli,
				Prefix: "/mmt/membership/smf",
				ID:     cfg.InstanceID,
				Shards: timerwheel.DefaultShards,
				Logger: log,
			})
			if err != nil {
				return nil, fmt.Errorf("smf: membership: %w", err)
			}
			owner = memberSet
		}
		wheel, err = timerwheel.New(timerwheel.Config{
			Fire:  onFire,
			Owner: owner, // nil ⇒ OwnAll, the "local" posture
			// Matches the etcd scheduler: a full PFCP §6.4
			// retransmission cycle is (1+NPFCPRetries)x
			// TPFCPRetransmit = 12 s.
			FireTimeout: config.OperatorDuration("SCHEDULER_LONG_FIRE_TIMEOUT"),
			Store:       timerwheel.NewUDSFStore(st),
			Realm:       "5gc",
			Storage:     "smf-timers",
			Logger:      log,
		})
		if err != nil {
			return nil, fmt.Errorf("smf: timerwheel: %w", err)
		}
		timers = wheel
		if memberSet != nil {
			// TAKEOVER. A membership change may have handed this
			// replica shards armed by somebody else, whose deadlines
			// exist only in the UDSF. Recover is idempotent (it
			// upserts), so reloading on every change rather than only
			// on gains is both simpler and safe.
			w := wheel
			memberSet.OnChange(func(ctx context.Context) {
				n, err := w.Recover(ctx)
				if err != nil {
					log.Error("smf: timer takeover reload", "err", err)
					return
				}
				if n > 0 {
					log.Info("smf: reloaded timers after membership change",
						"count", n, "ownedShards", memberSet.OwnedShards())
				}
			})
		}
		log.Info("smf: N1 timers on the sharded wheel (UDSF-durable), not etcd",
			"ownership", cfg.TimerOwnership)

	case leaderCli != nil:
		prefix := cfg.SchedulerPrefix
		if prefix == "" {
			return nil, errors.New("smf: SchedulerPrefix is required when the etcd scheduler is enabled")
		}
		sched, err = scheduler.New(scheduler.Config{
			Leader: leaderCli,
			Prefix: prefix,
			Tick:   config.OperatorDuration("NF_SCHEDULER_TICK"),
			// FireTimeout must cover a full PFCP §6.4 retransmission
			// cycle: (1+NPFCPRetries) × TPFCPRetransmit = 12 s.
			FireTimeout:      config.OperatorDuration("SCHEDULER_LONG_FIRE_TIMEOUT"),
			OperationTimeout: config.OperatorDuration("SCHEDULER_OPERATION_TIMEOUT"),
			LeaderRetry:      config.OperatorDuration("SCHEDULER_LEADER_RETRY"),
			OnFire:           onFire,
		})
		if err != nil {
			return nil, fmt.Errorf("smf: scheduler: %w", err)
		}
		timers = sched
	}

	if timers != nil {
		handlers.WithTimers(timers)
		// The supervisors persist each UPF's Recovery Time Stamp in the
		// UDSF and re-create lost sessions via the handlers when they
		// detect a restart (TS 29.244 §8.2.65). The anchor's restorer
		// re-drives the full sessions (incl. anchor-side ULCL rules);
		// each local PSA's restorer re-drives only that PSA's legs.
		hbSups = map[string]*pfcpSupervisor{
			cfg.UPFN4Addr: newPFCPSupervisor(timers, n4c, cfg.UPFN4Addr, log).
				WithRecovery(st, handlers),
		}
		for addr, psaCli := range psaClients {
			hbSups[addr] = newPFCPSupervisor(timers, psaCli, addr, log).
				WithRecovery(st, &psaRestorer{h: handlers, addr: addr})
		}
		*hbHolder = hbSups
	}

	// Optional Nchf_ConvergedCharging integration — the SMF is the
	// charging trigger for the PDU session.
	var chfCli *client.CHF
	if chfBase != "" || chfPool != nil {
		chfCli, err = client.NewCHF(client.CHFConfig{
			Endpoint:            chfBase,
			RequestTimeout:      config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:         config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout:     config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
			Logger:              log,
			NFPool:              chfPool,
			RatingGroup:         config.OperatorInt("SMF_CHF_RATING_GROUP"),
			RequestedUnitVolume: int64(config.OperatorInt("SMF_CHF_REQUESTED_UNIT_VOLUME")),
		})
		if err != nil {
			return nil, fmt.Errorf("smf: chf client: %w", err)
		}
		handlers.WithCharging(chfCli)
	}

	// Optional Nudm_SDM integration — subscribed DNN validation +
	// session-AMBR/5QI defaults at establishment.
	var udmCli *client.UDM
	if udmBase != "" || udmPool != nil {
		udmCli, err = client.NewUDM(client.UDMConfig{
			Endpoint:        udmBase,
			RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
			Logger:          log,
			NFPool:          udmPool,
		})
		if err != nil {
			return nil, fmt.Errorf("smf: udm client: %w", err)
		}
		handlers.WithSubscription(udmCli)
	}

	// Optional DN-AAA secondary authentication (TS 23.502 §4.3.2.3):
	// the listed DNNs gate their ESTABLISHMENT ACCEPT behind the
	// T3590-supervised EAP exchange of internal/server/secondaryauth.go.
	if len(cfg.SecondaryAuthDNNs) > 0 {
		if cfg.DNAAAEndpoint == "" {
			return nil, errors.New("smf: SMF_SECONDARY_AUTH_DNNS set but SMF_DNAAA_ENDPOINT empty")
		}
		dnaaaCli, err := dnaaa.New(dnaaa.Config{
			Endpoint:       cfg.DNAAAEndpoint,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		})
		if err != nil {
			return nil, fmt.Errorf("smf: dn-aaa client: %w", err)
		}
		dnns := make(map[string]bool, len(cfg.SecondaryAuthDNNs))
		for _, d := range cfg.SecondaryAuthDNNs {
			dnns[d] = true
		}
		handlers.WithSecondaryAuth(dnaaaCli, dnns)
	}

	// Optional Nnsacf_NSAC PDU-session admission control. Nnsacf is an
	// SBI, so the client below uses the same mandatory HTTP/2 transport
	// as Namf/Npcf/Nudm/Nchf (TS 29.500 V19.6.0 §5.2.1).
	var nsacfCli *client.NSACF
	if nsacfBase != "" || nsacfPool != nil {
		nsacfCli, err = client.NewNSACF(client.NSACFConfig{
			Endpoint:        nsacfBase,
			RequestTimeout:  config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			DialTimeout:     config.OperatorDuration("SBI_CLIENT_DIAL_TIMEOUT"),
			IdleConnTimeout: config.OperatorDuration("SBI_CLIENT_IDLE_CONN_TIMEOUT"),
			NFPool:          nsacfPool,
		})
		if err != nil {
			return nil, fmt.Errorf("smf: nsacf client: %w", err)
		}
		handlers.WithNSAC(nsacfCli)
	}

	healthReg := health.New()
	healthReg.Register("db", pool.Check)
	healthReg.RegisterDependency("udsf", st.Check)
	// N4 readiness reads the CACHED association state. It must NOT be
	// n4c.Check.
	//
	// n4c.Check sends a live PFCP Heartbeat and rides the TS 29.244
	// §6.4 reliable-delivery loop: NPFCPRetries(3) x TPFCPRetransmit(3s)
	// ~= 9 seconds before it can fail. The readiness probe runs every
	// 5s with the Kubernetes DEFAULT timeout of 1s. So the moment the
	// UPF became briefly unreachable, /readyz did not return 503 — it
	// HUNG, the kubelet gave up at 1s, and every SMF replica went
	// NotReady. NotReady removes them from the Service endpoints, and
	// an SMF with no endpoints is not a degraded SMF: the AMF cannot
	// dial it at all. Observed live during the 10k-cp rung, with all
	// 10,000 registrations succeeding and every single PDU session
	// failing on "dial tcp <smf clusterIP>: i/o timeout" while the SMF
	// pods themselves sat completely idle. Recovery required a manual
	// restart, because each 5s probe launched ANOTHER 9s exchange and
	// they piled up faster than they drained.
	//
	// health.CheckFunc's own contract says it "MUST respect ctx — the
	// readiness probe times out fast (typical Kubernetes default: 1s)".
	// A multi-second network exchange with a retry budget cannot honour
	// that, and no probe timeout tuning fixes it: the check is simply
	// the wrong KIND of operation for a probe.
	//
	// The association state is already maintained for us. The
	// pfcpSupervisor heartbeats every TPFCPHeartbeat(10s), declares the
	// association down when the retry budget is exhausted, and
	// re-associates on a later fire (TS 29.244 §6.2.6). Readiness reads
	// that decision instead of racing it — a memory read, no I/O.
	//
	// FLEET SEMANTICS: ready if ANY anchor is up. This core runs an
	// active-active UPF fleet (upf-a + upf-b) precisely so one UPF can
	// fail without taking sessions with it. Binding the SMF's existence
	// in service discovery to ONE anchor's reachability throws that
	// away — worse, it converts "one UPF is down" into "the core cannot
	// establish any PDU session", which is a strictly larger outage
	// than the fault that caused it. An SMF that can still reach a
	// second anchor belongs in the endpoints.
	healthReg.Register("n4", func(context.Context) error {
		if n4c.AssociationUp() {
			return nil
		}
		if fleet != nil {
			for _, u := range fleet.All() {
				// UPF.Client is typed `any` to avoid an import cycle
				// with the server package; assert only the one method
				// readiness needs.
				if c, ok := u.Client.(interface{ AssociationUp() bool }); ok && c.AssociationUp() {
					return nil
				}
			}
		}
		return errNoUPFAnchorUp
	})

	metricsReg := metrics.New()

	// Per-NF saturation (platform/observability/saturation): which of
	// the SMF's resources binds first. Wired for the 10k-cp rung, where
	// PDU establishment plateaued at ~52/s with the SMF idle and no
	// surface here to name why. See saturation.go for the candidates.
	sat := newSMFSaturation()
	sat.addSBIPool("namf-pool", amfCli)
	sat.addSBIPool("npcf-pool", pcfCli)
	sat.addSBIPool("nudm-pool", udmCli)
	sat.addSBIPool("nchf-pool", chfCli)
	sat.addSBIPool("nnsacf-pool", nsacfCli)
	sat.addPGPool("smf-postgres", pool)
	// Instances reached vs discovered, per producer. Used < Capacity is
	// the concentration signature that nothing in the estate could
	// report before.
	for _, pl := range smfPools {
		if pl != nil {
			sat.reg.Add(nfpool.Source(pl))
		}
	}
	sat.addPFCPWindow("n4-pending", n4c.Pending)
	for addr, psa := range psaClients {
		sat.addPFCPWindow("n4-pending-psa-"+addr, psa.Pending)
	}
	if fleet != nil {
		// Fleet anchors join at runtime; sum their windows dynamically.
		sat.addPFCPWindow("n4-pending-fleet", func() int {
			n := 0
			for _, u := range fleet.All() {
				if c, ok := u.Client.(*n4.Client); ok {
					n += c.Pending()
				}
			}
			return n
		})
	}
	metricsReg.MustRegister(saturation.NewCollector(sat.reg))

	// TS 28.552 PDU-session measurements. This call is the whole
	// difference between a metric that exists and one that is
	// observable -- the AMF's equivalent shipped with the type, the
	// counters and eight passing tests while NOTHING constructed it, so
	// the NF exposed only saturation gauges and a preflight check that
	// tested `[ -f pm.go ]` passed the entire time.
	//
	// Without it the 1M PDU phase stopped dead at 65,530 sessions and
	// the SMF logged nothing at all: no error, no warning. The rate had
	// to be read off UPF session tables and the tester's own output, and
	// the cause (an exhausted UE IP pool) off a Postgres row count.
	handlers.SetPM(server.NewSessionPM(metricsReg))

	sbiRouter := chi.NewRouter()
	sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
	// Bracket every Nsmf procedure: in-flight depth + tail latency,
	// measured where the work happens (two atomics + a ring append).
	nsmf := server.Router(handlers)
	sbiRouter.Mount("/nsmf-pdusession/v1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		end := sat.dispatch.Begin()
		defer func() {
			end()
			sat.latency.ObserveSince(start)
		}()
		nsmf.ServeHTTP(w, r)
	}))
	// Callback endpoints under NotificationBase — the PCF's
	// Npcf_SMPolicyControl UpdateNotify lands here (TS 29.512
	// §4.2.3.2) and triggers the T3591-supervised modification.
	sbiRouter.Mount("/callbacks", server.NotificationRouter(handlers))
	sbiComp, err := newHTTPComponent("sbi", cfg.SBIAddr, sbiRouter, log)
	if err != nil {
		return nil, err
	}

	probeRouter := chi.NewRouter()
	probeRouter.Method("GET", "/healthz", health.LiveHandler())
	probeRouter.Method("GET", "/readyz", healthReg.ReadyHandler())
	probeRouter.Method("GET", "/saturation", saturation.Handler(sat.reg))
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

	nrfReg, err = nrfreg.QuickRegistrar(cfg.NRFEndpoint, cfg.NfInstanceId,
		"SMF", cfg.AdvertisedFQDN,
		[]nrfreg.Service{{
			ServiceInstanceId: "nsmf-pdusession-0",
			ServiceName:       "nsmf-pdusession",
			Versions:          []nrfreg.ServiceVersion{{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"}},
			Scheme:            "http",
			NfServiceStatus:   "REGISTERED",
		}}, log)
	if err != nil {
		return nil, fmt.Errorf("smf: nrf registrar: %w", err)
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	mgr.Register(pool)
	mgr.Register(mig)
	mgr.Register(st)
	if leaderCli != nil {
		mgr.Register(leaderCli)
	}
	if sched != nil {
		mgr.Register(sched)
	}
	// The Set starts BEFORE the wheel: the wheel begins firing at
	// Start, and it must already know which shards are its own.
	if memberSet != nil {
		mgr.Register(memberSet)
	}
	if wheel != nil {
		mgr.Register(wheel)
	}
	// Discovery pools start before any SBI client that resolves through
	// them. This makes the first client probe use an NRF-selected producer
	// and prevents construction order from acting as a hidden static path.
	for _, pl := range smfPools {
		mgr.Register(pl)
	}
	mgr.Register(pcfCli)
	mgr.Register(amfCli)
	if chfCli != nil {
		mgr.Register(chfCli)
	}
	if udmCli != nil {
		mgr.Register(udmCli)
	}
	if nsacfCli != nil {
		mgr.Register(nsacfCli)
	}
	mgr.Register(n4c)
	for _, psaCli := range psaClients {
		mgr.Register(psaCli)
	}
	// After the n4 clients (associations up) and sched (Arm works):
	// arm the first persistent heartbeat per supervised UPF.
	for _, sup := range hbSups {
		mgr.Register(sup)
	}
	mgr.Register(probe)
	mgr.Register(metric)
	mgr.Register(sbiComp)
	if nrfReg != nil {
		mgr.Register(nrfReg)
	}

	return &App{mgr: mgr, id: cfg.NfInstanceId, sbi: sbiComp, probe: probe, metric: metric}, nil
}

// SBIAddr returns the resolved Nsmf endpoint.
func (a *App) SBIAddr() string { return a.sbi.Addr() }

// ProbeAddr returns the resolved probe endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// NfInstanceId returns this SMF's NF instance UUID.
func (a *App) NfInstanceId() uuid.UUID { return a.id }

// Run blocks until ctx is canceled or a signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// MustNewFromEnv is the cmd/smf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("smf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("smf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("smf: build app: %w", err))
	}
	return app
}
