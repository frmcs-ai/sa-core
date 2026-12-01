// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	nnsacf_gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnsacf_nsac"
	nnrf "github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/congestion"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/namfcomm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/namfloc"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nausf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nlmf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nnsacf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nnssf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nnwdaf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nsmf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nudm"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/autoscale"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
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

// Config carries the AMF binary's deployment configuration.
type Config struct {
	UDSF         state.Config
	Etcd         leader.Config
	NfInstanceId uuid.UUID

	// AutoscaleMode — "off" (default) | "advisory" | "enforce".
	// Advisory reports decisions without applying them; see
	// nf/amf/autoscale.go for why that is the default.
	AutoscaleMode              string
	AutoscaleMin, AutoscaleMax int
	AutoscaleInterval          time.Duration

	// CongestionControl arms 5GMM congestion control (TS 24.501
	// §5.3.10): "off" (default) | "on". It sheds live registrations
	// with a T3346 back-off, so it is opt-in per deployment.
	// CongestionInterval overrides the governor poll period.
	CongestionControl  string
	CongestionInterval time.Duration

	// TimerSubstrate selects where the 5GMM timers live:
	//
	//	"etcd"  (default) the leader-elected platform/scheduler
	//	"wheel"           the sharded platform/timerwheel, durable in
	//	                  the UDSF
	//
	// WHY THE AMF IS THE ONE THAT MATTERS. The SMF's timers are
	// per-procedure and short-lived. The AMF's MOBILE-REACHABLE timer
	// is per REGISTERED UE and runs for the best part of an hour, so
	// the armed population IS the subscriber population — ~350M at
	// 500M — and the arm/cancel RATE is driven by Service Request, the
	// highest-rate procedure in the network. Both numbers are orders of
	// magnitude past what a consensus store will take.
	//
	// Default stays "etcd" for the same reason it does on the SMF:
	// this is correctness-critical, and a live rung should promote it.
	TimerSubstrate string

	// TimerOwnership: "local" (default) | "membership". Only read when
	// TimerSubstrate is "wheel". See nf/smf/app.go for the trade-off.
	TimerOwnership string

	// InstanceID identifies this replica in its membership set.
	// Defaults to POD_NAME, then HOSTNAME.
	InstanceID string

	// DrainDeadline bounds graceful shutdown. Must stay inside the
	// pod's terminationGracePeriodSeconds. Zero uses the default.
	DrainDeadline time.Duration

	// Timetable-driven pre-warm (nf/amf/advisor.go). TimetablePath
	// empty ⇒ no advisor.
	TimetablePath            string
	TimetableArea            string
	AdvisorLead              time.Duration
	AdvisorHorizon           time.Duration
	AdvisorInterval          time.Duration
	AdvisorAttachWindow      time.Duration
	AdvisorDevicesPerReplica int

	// Replicas is the AMF set's current size as configured, used by the
	// advisory actuator. The AMF does not read it from the cluster —
	// see currentReplicas.
	Replicas int

	// PointerAuto — "etcd" claims a DISTINCT AMF pointer for this
	// replica from the set's etcd-leased pool (AMF_POINTER_AUTO,
	// Phase 3 AMF-set identity). Empty keeps the configured pointer.
	PointerAuto string

	// N2TNLEndpoints — additional N2 (SCTP) endpoints this AMF answers
	// on, beyond the one a gNB dialled. Advertised to each gNB at NG
	// Setup via AMF TNL Association To Add (TS 38.413 §9.2.6.7), which
	// is how N2 addressing changes without a RAN config change.
	// From AMF_N2_TNL_ENDPOINTS; empty ⇒ nothing advertised.
	N2TNLEndpoints []ngap.TNLEndpoint

	NGAPAddr      string // ":38412" in production
	NGAPTransport string // "sctp" (default) | explicit "tcp" test transport
	ProbeAddr     string // ":8081"
	MetricsAddr   string // ":9090"

	// PodAddr is THIS pod's cluster-internal "host:port" for the
	// cross-pod N2 forwarding surface served on the probe listener
	// (ngap/forward.go — implementation architecture, NOT a 3GPP
	// interface). Deploy expectation: env AMF_POD_ADDR built from a
	// status.podIP fieldRef, e.g. "$(POD_IP):8081" — see
	// deploy/k8s/base/amf/amf.yaml. Empty ⇒ forwarding unconfigured:
	// the legacy pod-local downlink behavior, byte-identical.
	PodAddr string

	Identity ngap.AMFIdentity

	// AUSFEndpoint is used only in the explicit static-routing mode where
	// NRFEndpoint is empty. NRF and static routing never fall back to one
	// another.
	AUSFEndpoint string

	// NRFEndpoint enables NRF-driven NF registration + discovery.
	// Empty = slice 2c behaviour (static AUSFEndpoint, no NRF).
	NRFEndpoint string

	// NSSFEndpoint enables NSSF NSSelection during UE registration.
	// Empty = slice 2c behaviour (hard-coded UE-cap echo).
	NSSFEndpoint string

	// NSACFEndpoint enables Nnsacf_NSAC number-of-UEs admission
	// reporting (INCREASE before Registration Accept). Empty = no
	// NSAC — UEs are admitted without a per-slice ceiling.
	NSACFEndpoint string

	// SMFEndpoint enables the PDU-session path: a UE's UL NAS
	// Transport carrying a 5GSM Establishment Request drives an
	// Nsmf CreateSMContext. It is used only when NRFEndpoint is empty;
	// NRF mode selects an SMF instance exclusively through discovery.
	// Empty and no NRF ⇒ 5GSM UL NAS Transport is rejected.
	SMFEndpoint string

	// LMFEndpoint enables the Namf_Location SBI surface (TS 29.518
	// §5.5.2.2 ProvidePositioningInfo): the GMLC's provide-pos-info is
	// served by relaying to this LMF's Nlmf_Location DetermineLocation.
	// Empty ⇒ no /namf-loc route — the pre-location SBI surface,
	// byte-identical.
	LMFEndpoint string

	// UDMEndpoint enables the Nudm_UECM serving-AMF registration leg
	// (TS 29.503 §5.3.2.2.2) at registration completion plus the
	// DeregistrationNotification callback consumer (§5.3.2.3.2).
	// Empty ⇒ no UECM leg, no callback route — the pre-UECM
	// behaviour, byte-identical on every surface.
	UDMEndpoint string

	// NWDAFEndpoint enables the Nnwdaf_AnalyticsInfo NF_LOAD consumer
	// (TS 29.520 §4.3.2.2 / TS 23.288 §6.5): a lifecycle poller
	// derives the Relative AMF Capacity (TS 38.413 §9.3.1.32) from the
	// analytics and re-broadcasts it via AMF Configuration Update
	// (§8.7.3). Empty ⇒ the static AMF_RELATIVE_CAPACITY value,
	// byte-identical.
	NWDAFEndpoint string

	// SBIAddr is the AMF's HTTP SBI listener — serves
	// Namf_Communication (the SMF's N1N2MessageTransfer target).
	// Default ":8080".
	SBIAddr string

	// AdvertisedSBIBase is the AMF's externally-reachable SBI base
	// URL, handed to the SMF as the smContextStatusUri host. Defaults
	// to "http://" + AdvertisedFQDN + ":8080".
	AdvertisedSBIBase string

	// ServingNetworkName (TS 33.501 §6.1.1.4 SN-Name). Optional —
	// derived from Identity.ServedGUAMIs[0] if empty.
	ServingNetworkName string

	// ABBA — 5G Anti-Bidding-down-Between-Architectures value
	// (TS 33.501 §6.1.3.2). Two bytes; defaults to {0x00, 0x00}.
	ABBA []byte

	// NAS security algorithm preference is operator configuration, in
	// descending order. The AMF intersects these lists with the UE's
	// reported capability; it never invents a capability or silently
	// falls back to a null/unsupported algorithm.
	NASIntegrityAlgorithmPreference []uint8
	NASCipheringAlgorithmPreference []uint8

	// SchedulerPrefix — etcd key prefix for persistent NAS timers.
	// Defaults to "/mmt/amf/timers/".
	SchedulerPrefix string

	// AdvertisedFQDN is the FQDN the AMF publishes in its NF Profile
	// (NRF). Defaults to "amf.5gc.svc.cluster.local".
	AdvertisedFQDN string
}

// ConfigFromEnv reads:
//
//	UDSF_ENDPOINT                  required (substrate state)
//	UDSF_API_VERSION               default "v1"
//	UDSF_{REQUEST,DIAL,IDLE_CONN}_TIMEOUT
//	AMF_INSTANCE_ID                UUID; auto-generated if unset
//	AMF_NGAP_ADDR                  default ":38412"
//	AMF_PROBE_ADDR                 default ":8081"
//	AMF_METRICS_ADDR               default ":9090"
//	AMF_POD_ADDR                   optional — this pod's cluster-internal
//	                               "host:port" for cross-pod N2 forwarding
//	                               (probe port; "$(POD_IP):8081" via a
//	                               status.podIP fieldRef in K8s). Empty ⇒
//	                               legacy pod-local downlink behavior.
//	AMF_NAME                       required — operator-visible label
//	AMF_SERVED_GUAMI               required — "<plmn-hex>:<region>:<set>:<pointer>"; comma-separated for multiple
//	AMF_PLMN_SUPPORT_LIST          required — JSON array of per-PLMN S-NSSAI support
//	AMF_RELATIVE_CAPACITY          required — operator-selected NGAP RelativeAMFCapacity
//	AMF_NWDAF_ENDPOINT             optional — Nnwdaf_AnalyticsInfo base URL; enables
//	                               the NF_LOAD → RelativeAMFCapacity poller
//	AMF_POINTER_AUTO               "etcd" leases a distinct AMF pointer per replica
//	                               from the (region, set) pool — required for a real
//	                               AMF set; empty keeps the configured pointer
//	AMF_N2_TNL_ENDPOINTS           optional — additional N2 endpoints advertised to
//	                               each gNB at NG Setup, "ip[;usage[;weight]]"
//	                               comma-separated (usage ue|non-ue|both)
func ConfigFromEnv() (Config, error) {
	var cfg Config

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

	if idStr := config.String("AMF_INSTANCE_ID", ""); idStr != "" {
		u, err := uuid.Parse(idStr)
		if err != nil {
			return cfg, fmt.Errorf("amf: invalid AMF_INSTANCE_ID: %w", err)
		}
		cfg.NfInstanceId = u
	} else {
		cfg.NfInstanceId = uuid.New()
	}

	cfg.NGAPAddr = config.String("AMF_NGAP_ADDR", "")
	cfg.NGAPTransport = config.String("AMF_NGAP_TRANSPORT", "")
	cfg.ProbeAddr = config.String("AMF_PROBE_ADDR", "")
	cfg.MetricsAddr = config.String("AMF_METRICS_ADDR", "")
	cfg.PodAddr = config.String("AMF_POD_ADDR", "")

	cfg.Identity.AMFName = config.MustString("AMF_NAME")

	cfg.PointerAuto = config.String("AMF_POINTER_AUTO", "")
	if err := congestionConfigFromEnv(&cfg, config.String); err != nil {
		return cfg, err
	}
	if err := autoscaleConfigFromEnv(&cfg, config.String); err != nil {
		return cfg, err
	}
	if err := advisorConfigFromEnv(&cfg, config.String); err != nil {
		return cfg, err
	}

	if raw := config.String("AMF_N2_TNL_ENDPOINTS", ""); raw != "" {
		eps, err := parseTNLEndpoints(raw)
		if err != nil {
			return cfg, fmt.Errorf("amf: AMF_N2_TNL_ENDPOINTS: %w", err)
		}
		cfg.N2TNLEndpoints = eps
	}
	guamiRaw := config.MustString("AMF_SERVED_GUAMI")
	for _, g := range strings.Split(guamiRaw, ",") {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		parsed, err := parseGUAMISpec(g)
		if err != nil {
			return cfg, fmt.Errorf("amf: AMF_SERVED_GUAMI entry %q: %w", g, err)
		}
		cfg.Identity.ServedGUAMIs = append(cfg.Identity.ServedGUAMIs, parsed)
	}
	if len(cfg.Identity.ServedGUAMIs) == 0 {
		return cfg, errors.New("amf: AMF_SERVED_GUAMI must list at least one GUAMI")
	}

	plmnSupport, err := parsePLMNSupportList(config.MustString("AMF_PLMN_SUPPORT_LIST"))
	if err != nil {
		return cfg, fmt.Errorf("amf: AMF_PLMN_SUPPORT_LIST: %w", err)
	}
	cfg.Identity.PLMNSupportList = plmnSupport

	capStr := config.MustString("AMF_RELATIVE_CAPACITY")
	capVal, err := strconv.ParseUint(capStr, 10, 8)
	if err != nil {
		return cfg, fmt.Errorf("amf: invalid AMF_RELATIVE_CAPACITY: %w", err)
	}
	cfg.Identity.RelativeAMFCapacity = uint8(capVal)

	// Slice 2b: optional Nausf + scheduler/etcd wiring. Empty
	// AUSF_ENDPOINT means "slice 1 / 2a" mode — InitialUEMessage is
	// dispatched but reaches no AUSF; the gmm dispatcher is wired
	// without Nausf and rejects all attaches with a placeholder.
	cfg.AUSFEndpoint = config.String("AMF_AUSF_ENDPOINT", "")
	cfg.NRFEndpoint = config.String("AMF_NRF_ENDPOINT", "")
	cfg.NSSFEndpoint = config.String("AMF_NSSF_ENDPOINT", "")
	cfg.NSACFEndpoint = config.String("AMF_NSACF_ENDPOINT", "")
	cfg.SMFEndpoint = config.String("AMF_SMF_ENDPOINT", "")
	cfg.LMFEndpoint = config.String("AMF_LMF_ENDPOINT", "")
	cfg.UDMEndpoint = config.String("AMF_UDM_ENDPOINT", "")
	cfg.NWDAFEndpoint = config.String("AMF_NWDAF_ENDPOINT", "")
	cfg.ServingNetworkName = config.String("AMF_SERVING_NETWORK_NAME", "")
	var algErr error
	cfg.NASIntegrityAlgorithmPreference, algErr = parseNASAlgorithmPreference(
		config.String("AMF_NAS_INTEGRITY_ALGORITHMS", ""), "NIA", false)
	if algErr != nil {
		return cfg, algErr
	}
	cfg.NASCipheringAlgorithmPreference, algErr = parseNASAlgorithmPreference(
		config.String("AMF_NAS_CIPHERING_ALGORITHMS", ""), "NEA", true)
	if algErr != nil {
		return cfg, algErr
	}
	cfg.AdvertisedFQDN = config.MustString("AMF_ADVERTISED_FQDN")
	cfg.SBIAddr = config.MustString("AMF_SBI_ADDR")
	cfg.AdvertisedSBIBase = config.MustString("AMF_ADVERTISED_SBI_BASE")

	if eps := strings.TrimSpace(config.String("ETCD_ENDPOINTS", "")); eps != "" {
		etcdCfg, err := leader.ConfigFromEnv()
		if err != nil {
			return cfg, fmt.Errorf("amf: etcd config: %w", err)
		}
		cfg.Etcd = etcdCfg
	}
	cfg.SchedulerPrefix = config.String("AMF_SCHEDULER_PREFIX", "")

	return cfg, nil
}

// parseNASAlgorithmPreference parses an explicit, ordered operator policy
// such as "NIA2" or "NEA2,NEA0". Only algorithms implemented by this AMF
// are accepted. An empty policy is invalid: TS 24.501 security selection
// must not depend on an in-code default.
func parseNASAlgorithmPreference(raw, family string, allowNull bool) ([]uint8, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		key := "AMF_NAS_INTEGRITY_ALGORITHMS"
		if family == "NEA" {
			key = "AMF_NAS_CIPHERING_ALGORITHMS"
		}
		return nil, fmt.Errorf("amf: %s is required", key)
	}
	seen := make(map[uint8]bool)
	var out []uint8
	for _, token := range strings.Split(raw, ",") {
		token = strings.ToUpper(strings.TrimSpace(token))
		if !strings.HasPrefix(token, family) {
			return nil, fmt.Errorf("amf: invalid %s algorithm %q", family, token)
		}
		id64, err := strconv.ParseUint(strings.TrimPrefix(token, family), 10, 8)
		if err != nil {
			return nil, fmt.Errorf("amf: invalid %s algorithm %q: %w", family, token, err)
		}
		id := uint8(id64)
		if id != 2 && !(allowNull && id == 0) {
			return nil, fmt.Errorf("amf: %s%d is not implemented", family, id)
		}
		if seen[id] {
			return nil, fmt.Errorf("amf: duplicate %s%d", family, id)
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

// parseGUAMISpec decodes "<plmn-hex>:<region-dec>:<set-dec>:<pointer-dec>".
// region 0..255, set 0..1023, pointer 0..63.
// parseTNLEndpoints parses AMF_N2_TNL_ENDPOINTS: comma-separated
// entries of "ip[;usage[;weight]]". Semicolons separate the fields
// because IPv6 literals contain colons.
//
//	"10.20.30.40;both;200,2001:db8::5;non-ue;10"
//
// usage ∈ {ue, non-ue, both}; omitted ⇒ the optional IE is left out
// and the gNB applies its own default. weight ∈ 0..255 (TNL Address
// Weight Factor), default 0.
func parseTNLEndpoints(raw string) ([]ngap.TNLEndpoint, error) {
	var out []ngap.TNLEndpoint
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		fields := strings.Split(entry, ";")
		ip, err := netip.ParseAddr(strings.TrimSpace(fields[0]))
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w", entry, err)
		}
		ep := ngap.TNLEndpoint{IP: ip}
		if len(fields) > 1 {
			switch u := strings.ToLower(strings.TrimSpace(fields[1])); u {
			case "":
			case "ue":
				ep.Usage = ngap.TNLUsageUE
			case "non-ue":
				ep.Usage = ngap.TNLUsageNonUE
			case "both":
				ep.Usage = ngap.TNLUsageBoth
			default:
				return nil, fmt.Errorf("entry %q: usage must be ue|non-ue|both, got %q", entry, u)
			}
		}
		if len(fields) > 2 {
			if w := strings.TrimSpace(fields[2]); w != "" {
				v, err := strconv.ParseUint(w, 10, 8)
				if err != nil {
					return nil, fmt.Errorf("entry %q: weight: %w", entry, err)
				}
				ep.Weight = uint8(v)
			}
		}
		if len(fields) > 3 {
			return nil, fmt.Errorf("entry %q: expected at most ip;usage;weight", entry)
		}
		out = append(out, ep)
	}
	if len(out) == 0 {
		return nil, errors.New("no endpoints parsed")
	}
	return out, nil
}

func parseGUAMISpec(s string) (ngap.ServedGUAMI, error) {
	var g ngap.ServedGUAMI
	parts := strings.Split(s, ":")
	if len(parts) != 4 {
		return g, fmt.Errorf("expected 4 colon-separated fields, got %d", len(parts))
	}
	plmn, err := hex.DecodeString(parts[0])
	if err != nil {
		return g, fmt.Errorf("plmn: %w", err)
	}
	if len(plmn) != 3 {
		return g, fmt.Errorf("plmn must be 3 octets, got %d", len(plmn))
	}
	g.PLMN = plmn
	region, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil {
		return g, fmt.Errorf("region: %w", err)
	}
	g.AMFRegionID = byte(region)
	set, err := strconv.ParseUint(parts[2], 10, 16)
	if err != nil {
		return g, fmt.Errorf("set: %w", err)
	}
	if set > 0x3FF {
		return g, fmt.Errorf("set %d > 1023", set)
	}
	g.AMFSetID = uint16(set)
	ptr, err := strconv.ParseUint(parts[3], 10, 8)
	if err != nil {
		return g, fmt.Errorf("pointer: %w", err)
	}
	if ptr > 0x3F {
		return g, fmt.Errorf("pointer %d > 63", ptr)
	}
	g.AMFPointer = byte(ptr)
	return g, nil
}

// App is the built-but-not-started AMF.
type App struct {
	mgr        *lifecycle.Manager
	state      *state.Client
	leader     *leader.Client
	scheduler  *scheduler.Scheduler
	ngapServer *ngap.Server
	sbi        *httpComponent
	probe      *httpComponent
	metric     *httpComponent
	id         uuid.UUID
}

// NewOpts permits dependency-injection used by tests: a pre-built
// NGAP Listener (TCP for in-process tests, SCTP in production).
type NewOpts struct {
	NGAPListener ngap.Listener
}

// New constructs the AMF App with production defaults (SCTP transport
// is wired in a follow-up commit; until then production also uses
// TCP framing).
func New(cfg Config) (*App, error) {
	return NewWith(cfg, NewOpts{})
}

// NewWith is the dependency-injection variant. Pass NewOpts.NGAPListener
// to inject a custom listener; otherwise a TCP listener is built from
// cfg.NGAPAddr.
func NewWith(cfg Config, opts NewOpts) (*App, error) {
	if cfg.NfInstanceId == uuid.Nil {
		cfg.NfInstanceId = uuid.New()
	}
	log := slog.Default()

	st, err := state.New(cfg.UDSF)
	if err != nil {
		return nil, fmt.Errorf("amf: state client: %w", err)
	}
	store := ngap.NewGnbStore(st, "amf", "gnb-ctx")

	// Optional substrate components. Wired when their config is
	// supplied so test callers can opt-in cheaply.
	var (
		leaderCli *leader.Client
		sched     *scheduler.Scheduler
		wheel     *timerwheel.Wheel
		memberSet *membership.Set
		nausfCli  *nausf.Client
		nudmCli   *nudm.Client
	)
	if len(cfg.Etcd.Endpoints) > 0 {
		leaderCli, err = leader.New(cfg.Etcd)
		if err != nil {
			return nil, fmt.Errorf("amf: leader: %w", err)
		}
	}

	// AMF SET (Phase 3): claim a DISTINCT pointer for this replica so
	// region+set is shared but the GUTI space is partitioned — the
	// real TS 23.501 §5.21.2 set identity instead of N clones of
	// pointer 0. Opt-in via AMF_POINTER_AUTO=etcd; without it the
	// configured pointer is used unchanged (byte-identical legacy).
	// releasePointer revokes the etcd lease on shutdown so the pointer
	// returns to the set immediately rather than after its TTL. nil
	// when no pointer was leased.
	var releasePointer func()
	if cfg.PointerAuto == "etcd" && len(cfg.Etcd.Endpoints) > 0 && len(cfg.Identity.ServedGUAMIs) > 0 {
		g0 := cfg.Identity.ServedGUAMIs[0]
		holder := os.Getenv("HOSTNAME")
		if holder == "" {
			holder = "amf"
		}
		ptr, release, perr := claimAMFPointer(cfg.Etcd.Endpoints, g0.AMFRegionID, g0.AMFSetID, holder, slog.Default())
		if perr != nil {
			return nil, fmt.Errorf("amf: pointer claim: %w", perr)
		}
		releasePointer = release
		for i := range cfg.Identity.ServedGUAMIs {
			cfg.Identity.ServedGUAMIs[i].AMFPointer = ptr
		}
	}

	abba := cfg.ABBA
	if len(abba) == 0 {
		abba = []byte{0x00, 0x00}
	}
	snName := cfg.ServingNetworkName
	if snName == "" && len(cfg.Identity.ServedGUAMIs) > 0 {
		// Default SN-Name from the first served GUAMI's PLMN.
		mcc, mnc := plmnFromBCD(cfg.Identity.ServedGUAMIs[0].PLMN)
		snName = "5G:mnc" + mnc + ".mcc" + mcc + ".3gppnetwork.org"
	}

	// NRF wiring (optional). Static routing and NRF-based direct
	// communication are distinct deployment modes (TS 23.501 Annex E):
	// once NRF mode is selected, no request may use a static endpoint as
	// an implicit substitute for a missing discovery candidate.
	var (
		nrfCli      *nnrf.Client
		nrfReg      *nnrf.Registrar
		ausfBaseURL = cfg.AUSFEndpoint
		smfBaseURL  = cfg.SMFEndpoint
		udmBaseURL  = cfg.UDMEndpoint
		smfPool     *nfpool.Pool
		ausfPool    *nfpool.Pool
		udmPool     *nfpool.Pool
	)
	if cfg.NRFEndpoint != "" {
		nrfCli, err = nnrf.New(nnrf.Config{
			Endpoint:       cfg.NRFEndpoint,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		})
		if err != nil {
			return nil, fmt.Errorf("amf: nnrf client: %w", err)
		}
		ausfBaseURL, smfBaseURL, udmBaseURL = "", "", ""
		poolFor := func(target string) (*nfpool.Pool, error) {
			p, pErr := nfpool.New(nfpool.Config{
				Target:   target,
				Discover: nrfCli.PoolDiscoverer(target, "AMF"),
				Logger:   log,
			})
			if pErr != nil {
				return nil, fmt.Errorf("amf: %s discovery pool: %w", target, pErr)
			}
			return p, nil
		}
		if ausfPool, err = poolFor("AUSF"); err != nil {
			return nil, err
		}
		if smfPool, err = poolFor("SMF"); err != nil {
			return nil, err
		}
		if udmPool, err = poolFor("UDM"); err != nil {
			return nil, err
		}
	}

	// NSSF client (optional).
	var nssfCli *nnssf.Client
	if cfg.NSSFEndpoint != "" {
		nssfCli, err = nnssf.New(nnssf.Config{
			Endpoint:       cfg.NSSFEndpoint,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		})
		if err != nil {
			return nil, fmt.Errorf("amf: nnssf client: %w", err)
		}
	}

	// NSACF client (optional) for number-of-UEs admission control.
	var nsacfCli *nnsacf.Client
	if cfg.NSACFEndpoint != "" {
		nsacfCli, err = nnsacf.New(nnsacf.Config{
			Endpoint:       cfg.NSACFEndpoint,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		})
		if err != nil {
			return nil, fmt.Errorf("amf: nnsacf client: %w", err)
		}
	}

	// SMF client for the PDU-session path. In NRF mode it is
	// discovery-only and fails the individual operation until an SMF
	// candidate is registered; static mode uses only SMFEndpoint.
	// SMF SELECTION IS PER REQUEST, NOT PER PROCESS.
	//
	// This used to call DiscoverFirst and keep the single URL it
	// returned. The name was honest; the architecture was not. TS 23.501
	// Annex E Model B expects the consumer to select an NF INSTANCE, and
	// one URL is not a selection -- in this deployment it resolved to
	// the SMF ClusterIP, i.e. back to the VIP discovery was meant to
	// replace.
	//
	// It looked fine under HTTP/1.1 only because kube-proxy balances
	// CONNECTIONS, and one-request-per-connection meant plenty of them.
	// h2c multiplexes every request onto one connection, so each AMF pod
	// pinned to one SMF pod. Measured over 150,000 sessions: 8 SMF
	// replicas, 3 reached, 98.8% of the work on those 3 while 5 sat at
	// ~15 CPU-seconds.
	//
	var nsmfCli *nsmf.Client
	if smfBaseURL != "" || smfPool != nil {
		nsmfCli, err = nsmf.New(nsmf.Config{
			Endpoint:       smfBaseURL,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			NFPool:         smfPool,
		})
		if err != nil {
			return nil, fmt.Errorf("amf: nsmf client: %w", err)
		}
	}

	var gmmDisp *gmm.Dispatcher
	if ausfBaseURL != "" || ausfPool != nil {
		// SBI OAuth2 (Phase 4): with AMF_OAUTH2=nrf the AMF fetches
		// Nnrf_AccessToken bearer tokens (audience AUSF) and presents
		// them on every Nausf call. Unset = legacy open SBI.
		var bearer func(context.Context) (string, error)
		if os.Getenv("AMF_OAUTH2") == "nrf" && cfg.NRFEndpoint != "" {
			ts := nnrf.NewTokenSource(cfg.NRFEndpoint, cfg.NfInstanceId, "AMF")
			bearer = func(ctx context.Context) (string, error) { return ts.Token(ctx, "AUSF") }
			slog.Default().Info("amf: SBI OAuth2 ON — presenting NRF tokens to AUSF")
		}
		nausfCli, err = nausf.New(nausf.Config{
			Endpoint:       ausfBaseURL,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			BearerToken:    bearer,
			NFPool:         ausfPool,
		})
		if err != nil {
			return nil, fmt.Errorf("amf: nausf client: %w", err)
		}

		// GUTI components — borrow the first served GUAMI's PLMN +
		// region/set/pointer. Real AMFs would have a separate
		// "served-GUAMI for new UEs" config; slice 2c keeps it simple.
		var (
			gutiPLMN    []byte
			gutiRegion  byte
			gutiSet     uint16
			gutiPointer byte
		)
		if len(cfg.Identity.ServedGUAMIs) > 0 {
			g0 := cfg.Identity.ServedGUAMIs[0]
			gutiPLMN = append([]byte(nil), g0.PLMN...)
			gutiRegion = g0.AMFRegionID
			gutiSet = g0.AMFSetID
			gutiPointer = g0.AMFPointer
		}

		gmmCfg := gmm.Config{
			State: st,
			Nausf: nausfCli,
			NASCodec: gmm.NASEncoder{
				EncodeRegistrationReject:     encodeRegistrationReject,
				EncodeAuthenticationRequest:  encodeAuthenticationRequest,
				DecodeAuthenticationResponse: decodeAuthenticationResponse,
			},
			ServingNetworkName:              snName,
			ABBA:                            abba,
			NASIntegrityAlgorithmPreference: append([]uint8(nil), cfg.NASIntegrityAlgorithmPreference...),
			NASCipheringAlgorithmPreference: append([]uint8(nil), cfg.NASCipheringAlgorithmPreference...),
			GUTIPLMN:                        gutiPLMN,
			GUTIRegionID:                    gutiRegion,
			GUTISetID:                       gutiSet,
			GUTIPointer:                     gutiPointer,
			NFInstanceID:                    cfg.NfInstanceId,
		}
		if nssfCli != nil {
			gmmCfg.Nssf = nssfAdapter{client: nssfCli}
		}
		if nsacfCli != nil {
			gmmCfg.Nsacf = nsacfAdapter{client: nsacfCli}
		}
		if nsmfCli != nil {
			gmmCfg.Nsmf = nsmfCli
			gmmCfg.ServingNfID = cfg.NfInstanceId
			gmmCfg.SmContextStatusBase = cfg.AdvertisedSBIBase
			if len(gutiPLMN) == 3 {
				mcc, mnc := plmnFromBCD(gutiPLMN)
				gmmCfg.ServingPLMN = gmm.SmfServingPlmn{Mcc: mcc, Mnc: mnc}
			}
		}

		// Nudm_UECM client (optional): registers this AMF as the UE's
		// serving AMF at registration completion, handing the UDM the
		// per-UE deregCallbackUri consumed by the callback router
		// mounted on the SBI listener below. Absent AMF_UDM_ENDPOINT ⇒
		// no UECM leg — legacy behaviour byte-identical.
		if (udmBaseURL != "" || udmPool != nil) && len(cfg.Identity.ServedGUAMIs) > 0 {
			g0 := cfg.Identity.ServedGUAMIs[0]
			mcc, mnc := plmnFromBCD(g0.PLMN)
			nudmCli, err = nudm.New(nudm.Config{
				Endpoint:       udmBaseURL,
				RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
				AMFInstanceID:  cfg.NfInstanceId,
				MCC:            mcc,
				MNC:            mnc,
				AMFIDHex:       amfIDHex(g0.AMFRegionID, g0.AMFSetID, g0.AMFPointer),
				CallbackBase:   cfg.AdvertisedSBIBase,
				NFPool:         udmPool,
			})
			if err != nil {
				return nil, fmt.Errorf("amf: nudm client: %w", err)
			}
			gmmCfg.Nudm = nudmCli
		}

		// Scheduler is wired only if etcd is configured. The gmm
		// dispatcher tolerates a nil Scheduler — TimerOps then error
		// out at Dispatch time (fsm.ErrSchedulerRequired).
		//
		// scheduler.OnFire needs the gmm.Dispatcher to call back into
		// for the EventT3560Expired event. Use a *gmm.Dispatcher
		// pointer captured by closure: we build the scheduler with a
		// closure that reads the pointer, then build gmm with that
		// scheduler, then assign the pointer.
		var gmmHolder **gmm.Dispatcher
		switch {
		case cfg.TimerSubstrate == "wheel":
			if st == nil {
				return nil, fmt.Errorf("amf: AMF_TIMER_SUBSTRATE=wheel needs the UDSF for durability")
			}
			holder := new(*gmm.Dispatcher)
			gmmHolder = holder
			var owner timerwheel.Owner
			if cfg.TimerOwnership == "membership" {
				if leaderCli == nil {
					return nil, fmt.Errorf("amf: AMF_TIMER_OWNERSHIP=membership needs ETCD_ENDPOINTS")
				}
				if cfg.InstanceID == "" {
					return nil, fmt.Errorf("amf: AMF_TIMER_OWNERSHIP=membership needs POD_NAME or HOSTNAME")
				}
				memberSet, err = membership.New(membership.Config{
					Client: leaderCli,
					Prefix: "/mmt/membership/amf",
					ID:     cfg.InstanceID,
					Shards: timerwheel.DefaultShards,
					Logger: log,
				})
				if err != nil {
					return nil, fmt.Errorf("amf: membership: %w", err)
				}
				owner = memberSet
			}
			wheel, err = timerwheel.New(timerwheel.Config{
				Owner:       owner, // nil ⇒ OwnAll, the "local" posture
				FireTimeout: config.OperatorDuration("SCHEDULER_SHORT_FIRE_TIMEOUT"),
				Store:       timerwheel.NewUDSFStore(st),
				Realm:       "amf",
				Storage:     "amf-timers",
				Logger:      log,
				// DERIVED TIMERS. The reachability pair is a pure function
				// of the UE context the AMF already persists, so the wheel
				// must not write it a second time — at 500M that write is
				// per idle transition, i.e. per Service Request, and is the
				// largest single write in the core.
				// See nf/amf/internal/gmm/reachability.go.
				IsDerived: gmm.IsDerivedTimer,
				Rederive: func(ctx context.Context, arm timerwheel.DerivedArmFunc) (int, error) {
					return gmm.RederiveReachability(ctx, st, gmm.ArmAt(arm))
				},
				Fire: func(ctx context.Context, entityKey string, ev fsm.Event) {
					if h := *holder; h != nil {
						h.OnTimerExpired(ctx, entityKey, ev)
					}
				},
			})
			if err != nil {
				return nil, fmt.Errorf("amf: timerwheel: %w", err)
			}
			gmmCfg.Scheduler = wheel
			if memberSet != nil {
				w := wheel
				memberSet.OnChange(func(ctx context.Context) {
					if n, rerr := w.Recover(ctx); rerr != nil {
						log.Error("amf: timer takeover reload", "err", rerr)
					} else if n > 0 {
						log.Info("amf: reloaded timers after membership change",
							"count", n, "ownedShards", memberSet.OwnedShards())
					}
				})
			}
			log.Info("amf: 5GMM timers on the sharded wheel (UDSF-durable), not etcd",
				"ownership", cfg.TimerOwnership)

		case leaderCli != nil:
			prefix := cfg.SchedulerPrefix
			if prefix == "" {
				prefix = "/mmt/amf/timers/"
			}
			holder := new(*gmm.Dispatcher)
			gmmHolder = holder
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
				return nil, fmt.Errorf("amf: scheduler: %w", err)
			}
			gmmCfg.Scheduler = sched
		}

		gmmDisp, err = gmm.New(gmmCfg)
		if err != nil {
			return nil, fmt.Errorf("amf: gmm dispatcher: %w", err)
		}
		if gmmHolder != nil {
			*gmmHolder = gmmDisp
		}
	}

	listener := opts.NGAPListener
	if listener == nil {
		listener, err = buildNGAPListener(cfg.NGAPTransport, cfg.NGAPAddr)
		if err != nil {
			return nil, fmt.Errorf("amf: ngap listener: %w", err)
		}
	}
	ngapServer := ngap.NewServer(listener, store, cfg.Identity, gmmDisp, log)
	// Extra N2 endpoints this AMF answers on, offered to each gNB at NG
	// Setup so the RAN can spread associations across them without a
	// RAN config change (TS 38.413 §9.2.6.7). Empty ⇒ nothing sent.
	if len(cfg.N2TNLEndpoints) > 0 {
		ngapServer.SetAdvertisedTNLEndpoints(cfg.N2TNLEndpoints)
	}
	if cfg.PodAddr != "" {
		// Cross-pod N2 forwarding (ngap/forward.go — implementation
		// architecture, not a 3GPP interface): this pod advertises
		// PodAddr as the owner of its gNB associations in the UDSF
		// gnb-ctx records and serves /internal/n2/forward on the probe
		// listener (mounted below). Unset AMF_POD_ADDR ⇒ legacy
		// pod-local behavior, byte-identical.
		if err := ngapServer.ConfigureForwarding(ngap.ForwardingConfig{PodAddr: cfg.PodAddr}); err != nil {
			return nil, fmt.Errorf("amf: n2 forwarding: %w", err)
		}
	}
	if gmmDisp != nil {
		// Reverse edge for T3513: on expiry the gmm dispatcher
		// reinitiates paging through the NGAP server (TS 24.501
		// §5.6.2.2.1). Late-bound because the NGAP server takes the
		// dispatcher as a constructor argument.
		gmmDisp.SetPager(ngapServer)
		// Reverse edge for the network-initiated procedures (Identity
		// Request retransmit, Configuration Update Command, MT
		// Deregistration Request): out-of-band downlink NAS via
		// DownlinkNASTransport.
		gmmDisp.SetDownlinkSender(ngapServer)
		// Reverse edge for the N2-handover guard timers: on
		// THandoverPrep / TRelocOverall expiry the gmm dispatcher
		// notifies the source / releases the target through the NGAP
		// server (TS 38.413 §8.4.1.3 / §8.3.3.2).
		gmmDisp.SetHandoverSignaller(ngapServer)
		// Reverse edge for the AMF-initiated AN release (TS 23.502
		// §4.2.6 step 1 alternative, admin-triggered): the UE CONTEXT
		// RELEASE COMMAND toward the serving gNB.
		gmmDisp.SetANReleaseSignaller(ngapServer)
	}

	healthReg := health.New()
	healthReg.RegisterDependency("udsf", st.Check)

	metricsReg := metrics.New()

	// Per-NF saturation: what is this instance running out of, and
	// which resource gets there first. Registered on /metrics for
	// trends and alerts, and on the probe listener for the operator who
	// needs one answer now (platform/observability/saturation).
	sat := newAMFSaturation()
	// The UDSF pool is the resource that actually bound the AMF at the
	// 10K rung; MaxConnsPerHost is its ceiling. The source exists only
	// after state.Client.Start, so register lazily via a closure that
	// tolerates nil rather than ordering the wiring around it.
	sat.reg.AddFunc("udsf-pool", func() saturation.Sample {
		if p := st.Pool(); p != nil {
			return p.Sample()
		}
		return saturation.Sample{Unit: "requests"}
	})
	sat.addNGAPAssociations(ngapServer.AssociationCount, ngapAssociationCeiling)
	// UE-associated PDUs parked in the per-(association, stream) mailbox
	// (ngap/mailbox.go). Rising depth = receive loops outrunning the
	// procedure workers; the SMF chain, not the AMF, is usually why.
	sat.reg.Add(saturation.NewQueueSource("ngap-mailbox", ngapServer.MailboxDepth, 0))
	// The AMF's outbound SBI pools on the registration + PDU paths.
	// Each client is optional (nil when its NF isn't configured), so
	// register through nil-tolerant closures.
	sat.reg.AddFunc("nsmf-pool", func() saturation.Sample {
		if nsmfCli != nil {
			return nsmfCli.Pool().Sample()
		}
		return saturation.Sample{Unit: "requests"}
	})
	// HOW MANY SMF INSTANCES THIS AMF ACTUALLY REACHES.
	//
	// Used < Capacity is the concentration signature, and its absence is
	// why the defect ran unseen: every per-process gauge read healthy on
	// all eight SMF pods while five of them did nothing. Reading
	// "3 of 8" required scraping cumulative process_cpu_seconds per pod
	// and comparing by hand.
	for _, p := range []*nfpool.Pool{smfPool, ausfPool, udmPool} {
		if p != nil {
			sat.reg.Add(nfpool.Source(p))
		}
	}
	sat.reg.AddFunc("nausf-pool", func() saturation.Sample {
		if nausfCli != nil {
			return nausfCli.Pool().Sample()
		}
		return saturation.Sample{Unit: "requests"}
	})
	sat.reg.AddFunc("nudm-pool", func() saturation.Sample {
		if nudmCli != nil {
			return nudmCli.Pool().Sample()
		}
		return saturation.Sample{Unit: "requests"}
	})
	// Hot path: bracket every inbound NGAP PDU so in-flight depth and
	// dispatch tail latency are measured where the work actually
	// happens. Two atomics and a ring append per PDU.
	ngapServer.SetProcedureObserver(func() func() {
		start := time.Now()
		end := sat.dispatch.Begin()
		return func() {
			end()
			sat.gmmLatency.ObserveSince(start)
		}
	})
	// 5GMM congestion control (TS 24.501 §5.3.10) — the shedding
	// lever that actually ends a recovery storm, driven from the
	// same saturation surfaces the operator reads. Off by default.
	congGov, err := newCongestionControl(cfg, sat.reg, ngapServer, log)
	if err != nil {
		return nil, err
	}

	metricsReg.MustRegister(saturation.NewCollector(sat.reg))

	// TS 28.552 registration measurements. The dispatcher is nil-safe
	// without this call, which is exactly how it shipped: the counters,
	// the 5GMM cause normalisation and their tests all existed while
	// NOTHING ever constructed them. The AMF therefore exposed only
	// saturation gauges -- how full it was, never what it had DONE --
	// so "what is the registration rate?" had to be answered by
	// counting rows in Postgres and diffing valkey DBSIZE.
	//
	// Registering on the same registry /metrics serves is the whole
	// difference between a metric that exists and one that is
	// observable. Guarded because gmmDisp is nil when NGAP is disabled.
	if gmmDisp != nil {
		gmmDisp.SetPM(gmm.NewRegistrationPM(metricsReg))
	}

	probeRouter := chi.NewRouter()
	probeRouter.Method("GET", "/healthz", health.LiveHandler())
	probeRouter.Method("GET", "/saturation", saturation.Handler(sat.reg))

	// Policy-bounded autoscaling on top of the saturation signal.
	// ADVISORY by default: it reports what it would do and refuses what
	// would not help, but changes nothing until an operator opts in
	// with AMF_AUTOSCALE_MODE=enforce. The actuator is supplied by the
	// deployment; with none configured it can still read a replica
	// count and recommend.
	asCtl, err := newAutoscaleController(cfg, sat.reg, metricsReg, log)
	if err != nil {
		return nil, err
	}
	if asCtl != nil {
		probeRouter.Method("GET", "/autoscale", autoscale.Handler(asCtl))
	}

	// Timetable-driven pre-warm on top of the autoscaler. Its only
	// power is raising that governor's floor, within bounds it already
	// enforces (nf/amf/advisor.go).
	adv, err := newAdvisor(cfg, asCtl, log)
	if err != nil {
		return nil, err
	}
	if adv != nil {
		probeRouter.Method("GET", "/advisor", advisorHandler(adv))
	}
	probeRouter.Method("GET", "/readyz", healthReg.ReadyHandler())
	probeRouter.Mount("/debug/log", logger.DebugHandler())
	// Operator triggers for the network-initiated 5GMM procedures
	// (GUTI reallocation via CUC, MT de-registration) — same
	// runtime-management surface as /debug/log.
	probeRouter.Mount("/debug/amf", adminRouter(gmmDisp))
	if cfg.PodAddr != "" {
		// Pod-to-pod N2 forwarding receiver (ngap/forward.go) — an
		// internal implementation surface, not a 3GPP interface. Same
		// auth posture as the rest of the probe listener: the port is
		// cluster-internal, never exposed via Service/Ingress. Mounted
		// only when forwarding is configured, so the probe surface
		// stays byte-identical otherwise.
		probeRouter.Post(ngap.ForwardPath, ngapServer.N2ForwardHandler())
	}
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

	// SBI server — Namf_Communication (the SMF's N1N2MessageTransfer
	// target). Built whenever the PDU-session path is enabled; the
	// receiver forwards N1/N2 to the gNB via the NGAP server's
	// per-UE connection registry.
	var sbiComp *httpComponent
	if cfg.SBIAddr != "" {
		// The PagingTracker must stay a nil interface when gmmDisp is
		// a nil pointer (a non-nil interface holding a nil *Dispatcher
		// would pass namfcomm's nil check and then panic).
		var tracker namfcomm.PagingTracker
		if gmmDisp != nil {
			tracker = gmmDisp
		}
		namfHandlers := namfcomm.New(st, ngapServer, ngapServer, tracker, log)
		sbiRouter := chi.NewRouter()
		sbiRouter.Use(logger.TraceMiddleware(slog.Default()))
		sbiRouter.Mount("/namf-comm/v1", namfcomm.Router(namfHandlers))
		// Nudm_UECM DeregistrationNotification consumer (TS 29.503
		// §5.3.2.3.2) — mounted only when the UECM leg is enabled, so
		// the SBI surface stays byte-identical without AMF_UDM_ENDPOINT.
		if nudmCli != nil && gmmDisp != nil {
			sbiRouter.Mount(nudm.DeregCallbackPath, nudm.CallbackRouter(gmmDisp, log))
		}
		// Namf_Location ProvidePositioningInfo (TS 29.518 §5.5.2.2) —
		// mounted only when an LMF is wired, so the SBI surface stays
		// byte-identical without AMF_LMF_ENDPOINT. Pure relay + UE
		// context enricher: no per-request state is persisted.
		if cfg.LMFEndpoint != "" {
			lmfCli, err := nlmf.New(nlmf.Config{
				Endpoint:       cfg.LMFEndpoint,
				RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
			})
			if err != nil {
				return nil, fmt.Errorf("amf: nlmf client: %w", err)
			}
			locHandlers := namfloc.New(st, lmfCli, cfg.NfInstanceId, log)
			sbiRouter.Mount("/namf-loc/v1", namfloc.Router(locHandlers))
		}
		sbiComp, err = newHTTPComponent("sbi", cfg.SBIAddr, sbiRouter, log)
		if err != nil {
			return nil, err
		}
	}

	// NRF Registrar (lifecycle.Component). Built last so a startup
	// failure on the registrar leaves the substrate already
	// initialised — same shape as the other optional substrate bits.
	if nrfCli != nil {
		hbt := 30
		fqdn := cfg.AdvertisedFQDN
		cap_ := 100
		nfServices := []nnrf.Service{
			{
				ServiceInstanceId: "namf-comm-0",
				ServiceName:       "namf-comm",
				Versions: []nnrf.ServiceVersion{
					{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"},
				},
				Scheme:          "http",
				NfServiceStatus: "REGISTERED",
			},
		}
		if cfg.LMFEndpoint != "" {
			// Namf_Location is served only when an LMF is wired.
			nfServices = append(nfServices, nnrf.Service{
				ServiceInstanceId: "namf-loc-0",
				ServiceName:       "namf-loc",
				Versions: []nnrf.ServiceVersion{
					{ApiVersionInUri: "v1", ApiFullVersion: "1.0.0"},
				},
				Scheme:          "http",
				NfServiceStatus: "REGISTERED",
			})
		}
		profile := &nnrf.Profile{
			NfInstanceId:   cfg.NfInstanceId,
			NfType:         "AMF",
			NfStatus:       "REGISTERED",
			HeartBeatTimer: &hbt,
			Fqdn:           &fqdn,
			Capacity:       &cap_,
			NfServices:     &nfServices,
		}
		nrfReg, err = nnrf.NewRegistrar(nnrf.RegistrarConfig{
			Client: nrfCli, Profile: profile, Logger: log,
		})
		if err != nil {
			return nil, fmt.Errorf("amf: nrf registrar: %w", err)
		}
	}

	mgr := lifecycle.New(lifecycle.Logger(log))
	// Saturation -> Relative AMF Capacity. Registered ALWAYS, unlike
	// the NWDAF poller: it needs no external dependency, so an AMF set
	// load-balances on real instance health even in a deployment with
	// no analytics function at all.
	mgr.Register(newSaturationCapacityPoller(sat.reg, ngapServer, saturationCapacityPeriod, log))
	// The SMF instance pool's refresh loop. Registered as a component
	// rather than started at the construction site: this repo has twice
	// shipped a thing that was built, tested and never wired (the
	// registration PM counters, the NRF discovery cache), and both
	// degraded to silent no-ops that passed review.
	for _, p := range []*nfpool.Pool{smfPool, ausfPool, udmPool} {
		if p != nil {
			mgr.Register(p)
		}
	}
	// Registered AFTER ngapServer on purpose: lifecycle stops in
	// reverse order, so this runs BEFORE the listener closes and there
	// is still someone to tell the RAN. See nf/amf/drain.go.
	if adv != nil {
		mgr.Register(adv)
	}
	mgr.Register(newDrainComponent(ngapServer, parseDrainEndpoints(cfg),
		cfg.DrainDeadline, releasePointer, log))
	if asCtl != nil {
		mgr.Register(asCtl)
	}
	if congGov != nil {
		mgr.Register(congGov)
	}
	mgr.Register(st)
	if leaderCli != nil {
		mgr.Register(leaderCli)
	}
	if memberSet != nil {
		mgr.Register(memberSet)
	}
	if wheel != nil {
		mgr.Register(wheel)
	}
	if sched != nil {
		mgr.Register(sched)
	}
	mgr.Register(probe)
	mgr.Register(metric)
	if sbiComp != nil {
		mgr.Register(sbiComp)
	}
	mgr.Register(ngapServer)
	// NWDAF NF_LOAD → Relative AMF Capacity poller (optional). After
	// the NGAP server so the first poll can already broadcast.
	if cfg.NWDAFEndpoint != "" {
		nwdafCli, err := nnwdaf.New(nnwdaf.Config{
			Endpoint:       cfg.NWDAFEndpoint,
			RequestTimeout: config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT"),
		})
		if err != nil {
			return nil, fmt.Errorf("amf: nnwdaf client: %w", err)
		}
		mgr.Register(newCapacityPoller(nwdafCli, ngapServer, capacityPollPeriod, log))
	}
	if nrfReg != nil {
		// NRF registrar last so it announces this AMF only AFTER the
		// NGAP listener is accepting (peers calling back via Namf can
		// reach us).
		mgr.Register(nrfReg)
	}
	_ = nausfCli // kept alive via gmmDisp closure; lifecycle-less.
	_ = nssfCli  // ditto.

	return &App{
		mgr:        mgr,
		state:      st,
		leader:     leaderCli,
		scheduler:  sched,
		ngapServer: ngapServer,
		sbi:        sbiComp,
		probe:      probe,
		metric:     metric,
		id:         cfg.NfInstanceId,
	}, nil
}

// SBIAddr returns the resolved Namf SBI listener address, or "" when
// the PDU-session path is not enabled.
func (a *App) SBIAddr() string {
	if a.sbi == nil {
		return ""
	}
	return a.sbi.Addr()
}

// NGAPAddr returns the resolved NGAP listener address.
func (a *App) NGAPAddr() string { return a.ngapServer.LocalAddr() }

// ProbeAddr returns the resolved probe endpoint.
func (a *App) ProbeAddr() string { return a.probe.Addr() }

// MetricsAddr returns the resolved /metrics endpoint.
func (a *App) MetricsAddr() string { return a.metric.Addr() }

// NfInstanceId returns this AMF's NF instance UUID.
func (a *App) NfInstanceId() uuid.UUID { return a.id }

// Run blocks until ctx is canceled or a signal arrives.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// MustNewFromEnv is the cmd/amf entrypoint helper.
func MustNewFromEnv() *App {
	logger.InitWithControl(logger.MustConfigFromEnv("amf"))
	cfg, err := ConfigFromEnv()
	if err != nil {
		panic(fmt.Errorf("amf: load config: %w", err))
	}
	app, err := New(cfg)
	if err != nil {
		panic(fmt.Errorf("amf: build app: %w", err))
	}
	return app
}

// encodeRegistrationReject is the EncodeReject callback the gmm
// dispatcher invokes when synthesising a NAS Registration Reject
// (TS 24.501 §8.2.9).
func encodeRegistrationReject(cause5gmm uint8) ([]byte, error) {
	msg := &gennas.RegistrationReject{
		Cause5GMM: gennas.FiveGMMCause{Value: cause5gmm},
	}
	return msg.Encode()
}

// encodeCongestionReject is the reject that ends a recovery storm
// instead of re-timing it: cause #22 plus a T3346 back-off (TS 24.501
// §5.3.10), which the UE must observe before retrying.
//
// The AMF's other overload lever, NGAP OVERLOAD START, tells the gNB
// to send less — and a UE the gNB rejects retries immediately, so the
// storm oscillates against the throttle rather than decaying. Only a
// back-off timer tells the UE WHEN to come back, and only that makes
// the recovery finish. See congestion.go.
func encodeCongestionReject(backoff time.Duration) ([]byte, error) {
	t := gennas.GPRSTimer2{Value: congestion.EncodeGPRSTimer2(backoff)}
	msg := &gennas.RegistrationReject{
		Cause5GMM:  gennas.FiveGMMCause{Value: congestion.Cause5GMM},
		T3346Value: &t,
	}
	return msg.Encode()
}

// encodeAuthenticationRequest builds a NAS Authentication Request
// (TS 24.501 §8.2.1) with the supplied ngKSI, ABBA, RAND, AUTN.
func encodeAuthenticationRequest(ngKSI uint8, abba, rand, autn []byte) ([]byte, error) {
	if len(rand) != 16 {
		return nil, fmt.Errorf("amf: RAND len=%d, want 16", len(rand))
	}
	if len(autn) != 16 {
		return nil, fmt.Errorf("amf: AUTN len=%d, want 16", len(autn))
	}
	if len(abba) != 2 {
		return nil, fmt.Errorf("amf: ABBA len=%d, want 2", len(abba))
	}
	ngKSIIE := gennas.NASKeySetIdentifier{}
	ngKSIIE.Decode(ngKSI & 0x0F)
	spareIE := gennas.NASKeySetIdentifier{}
	spareIE.Decode(0)

	abbaIE := gennas.ABBA{Value: append([]byte(nil), abba...)}
	rndIE := gennas.AuthenticationParameterRAND{}
	if err := rndIE.DecodeBytes(rand); err != nil {
		return nil, fmt.Errorf("amf: AuthenticationParameterRAND: %w", err)
	}
	autnIE := gennas.AuthenticationParameterAUTN{}
	if err := autnIE.DecodeBytes(autn); err != nil {
		return nil, fmt.Errorf("amf: AuthenticationParameterAUTN: %w", err)
	}

	msg := &gennas.AuthenticationRequest{
		NgKSI:                       ngKSIIE,
		Spare:                       spareIE,
		ABBA:                        abbaIE,
		AuthenticationParameterRAND: &rndIE,
		AuthenticationParameterAUTN: &autnIE,
	}
	return msg.Encode()
}

// decodeAuthenticationResponse extracts the RES* bytes from a NAS
// Authentication Response (TS 24.501 §8.2.2).
func decodeAuthenticationResponse(payload []byte) ([]byte, error) {
	msg := &gennas.AuthenticationResponse{}
	if err := msg.Decode(payload); err != nil {
		return nil, err
	}
	if msg.AuthenticationResponseParameter == nil {
		return nil, fmt.Errorf("amf: AuthenticationResponseParameter missing")
	}
	return append([]byte(nil), msg.AuthenticationResponseParameter.EncodeBytes()...), nil
}

// plmnFromBCD decodes a 3-octet BCD-coded PLMN identity (TS 24.008
// §10.5.1.3) into (mcc, mnc) decimal strings.
// buildNGAPListener selects the NGAP transport per cfg.NGAPTransport:
//
//	"tcp"  — explicitly selected test-only TCP framing.
//	"sctp" — real Linux SCTP via raw syscalls. Requires the SCTP
//	         kernel module (`modprobe sctp`) and Linux builds.
//	         Production K8s deployments set this via env var.
//
// TS 38.412 N2 transport is SCTP. Invalid configuration must never
// silently substitute the private TCP test framing.
func buildNGAPListener(kind, addr string) (ngap.Listener, error) {
	switch kind {
	case "tcp":
		return ngap.NewTCPListener(addr)
	case "", "sctp":
		return ngap.NewSCTPListener(ngap.SCTPListenConfig{
			Addr:               addr,
			NumStreams:         config.OperatorInt("AMF_SCTP_NUM_STREAMS"),
			RTOInitialMs:       uint32(config.OperatorInt("AMF_SCTP_RTO_INITIAL_MS")),
			RTOMaxMs:           uint32(config.OperatorInt("AMF_SCTP_RTO_MAX_MS")),
			RTOMinMs:           uint32(config.OperatorInt("AMF_SCTP_RTO_MIN_MS")),
			AssocMaxRetx:       uint16(config.OperatorInt("AMF_SCTP_ASSOC_MAX_RETX")),
			SendBufferBytes:    config.OperatorInt("AMF_SCTP_SEND_BUFFER_BYTES"),
			ReceiveBufferBytes: config.OperatorInt("AMF_SCTP_RECEIVE_BUFFER_BYTES"),
			ListenBacklog:      config.OperatorInt("AMF_SCTP_LISTEN_BACKLOG"),
			WildcardAutoIP:     config.OperatorBool("AMF_SCTP_WILDCARD_AUTO_IP"),
			AutoIPExcludedPrefixes: strings.Split(
				config.OperatorString("AMF_SCTP_AUTO_IP_EXCLUDED_PREFIXES"), ","),
			AutoIPExcludedCIDRs: strings.Split(
				config.OperatorString("AMF_SCTP_AUTO_IP_EXCLUDED_CIDRS"), ","),
		})
	default:
		return nil, fmt.Errorf("amf: invalid AMF_NGAP_TRANSPORT %q (want sctp or explicit test transport tcp)", kind)
	}
}

// amfIDHex renders the 3-byte AMF Identifier (TS 23.003 §2.10.1:
// 8-bit Region + 10-bit Set + 6-bit Pointer) as 6 hex chars — the
// Guami.amfId string shape of TS 29.571 §5.4.4.1. Same bit packing as
// buildGUTIMobileIdentity in gmm/registration.go.
func amfIDHex(regionID byte, setID uint16, pointer byte) string {
	setHi := byte(setID >> 2)
	setLo := byte(setID&0x03)<<6 | (pointer & 0x3F)
	return fmt.Sprintf("%02x%02x%02x", regionID, setHi, setLo)
}

func plmnFromBCD(b []byte) (mcc, mnc string) {
	if len(b) != 3 {
		return "", ""
	}
	mccD := []byte{b[0] & 0x0f, b[0] >> 4, b[1] & 0x0f}
	mnc3 := b[1] >> 4
	mncD := []byte{b[2] & 0x0f, b[2] >> 4, mnc3}
	mcc = string([]byte{'0' + mccD[0], '0' + mccD[1], '0' + mccD[2]})
	if mncD[2] == 0xf {
		mnc = string([]byte{'0' + mncD[0], '0' + mncD[1]})
	} else {
		mnc = string([]byte{'0' + mncD[0], '0' + mncD[1], '0' + mncD[2]})
	}
	return mcc, mnc
}

// nssfAdapter bridges the concrete *nnssf.Client to the
// gmm.NssfClient interface (both define identical-shape structs
// under different package names — the gmm package can't import
// nnssf without an import cycle).
type nssfAdapter struct{ client *nnssf.Client }

func (a nssfAdapter) Select(ctx context.Context, nfType string, nfID uuid.UUID, tai gmm.NssfTai, info gmm.NssfSliceInfo) (*gmm.NssfAuthorizedSliceInfo, error) {
	req := nnssf.SliceInfoForRegistration{
		RequestedNssai:  make([]nnssf.Snssai, 0, len(info.RequestedNssai)),
		SubscribedNssai: make([]nnssf.SubscribedSnssai, 0, len(info.SubscribedNssai)),
	}
	for _, s := range info.RequestedNssai {
		req.RequestedNssai = append(req.RequestedNssai, nnssf.Snssai{SST: s.SST, SD: s.SD})
	}
	for _, s := range info.SubscribedNssai {
		req.SubscribedNssai = append(req.SubscribedNssai, nnssf.SubscribedSnssai{
			SubscribedSnssai:  nnssf.Snssai{SST: s.SubscribedSnssai.SST, SD: s.SubscribedSnssai.SD},
			DefaultIndication: s.DefaultIndication,
		})
	}
	var nTai nnssf.Tai
	nTai.PlmnId.Mcc = tai.PlmnId.Mcc
	nTai.PlmnId.Mnc = tai.PlmnId.Mnc
	nTai.Tac = tai.Tac

	resp, err := a.client.Select(ctx, nfType, nfID, nTai, req)
	if err != nil {
		return nil, err
	}
	out := &gmm.NssfAuthorizedSliceInfo{TargetAmfSet: resp.TargetAmfSet}
	for _, an := range resp.AllowedNssaiList {
		entry := gmm.NssfAllowedNssai{AccessType: an.AccessType}
		for _, s := range an.AllowedSnssaiList {
			entry.AllowedSnssaiList = append(entry.AllowedSnssaiList, gmm.NssfAllowedSnssai{
				AllowedSnssai: gmm.NssfSnssai{SST: s.AllowedSnssai.SST, SD: s.AllowedSnssai.SD},
			})
		}
		out.AllowedNssaiList = append(out.AllowedNssaiList, entry)
	}
	return out, nil
}

// nsacfAdapter bridges the concrete *nnsacf.Client to the
// gmm.NsacfClient interface, mapping gmm.NssfSnssai to the generated
// common.Snssai at the boundary.
type nsacfAdapter struct{ client *nnsacf.Client }

func (a nsacfAdapter) UpdateNumOfUEs(ctx context.Context, supi string, snssais []gmm.NssfSnssai, increase bool) ([]gmm.NssfSnssai, error) {
	req := make([]common.Snssai, 0, len(snssais))
	for _, s := range snssais {
		sn := common.Snssai{Sst: s.SST}
		if s.SD != "" {
			sd := s.SD
			sn.Sd = &sd
		}
		req = append(req, sn)
	}
	flag := nnsacf_gen.AcuFlag("INCREASE")
	if !increase {
		flag = nnsacf_gen.AcuFlag("DECREASE")
	}
	rej, err := a.client.UpdateNumOfUEs(ctx, supi, req, flag)
	if err != nil {
		return nil, err
	}
	out := make([]gmm.NssfSnssai, 0, len(rej))
	for _, sn := range rej {
		g := gmm.NssfSnssai{SST: sn.Sst}
		if sn.Sd != nil {
			g.SD = *sn.Sd
		}
		out = append(out, g)
	}
	return out, nil
}
