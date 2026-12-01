// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Command upf is the standalone UPF NF binary — the Phase-6 user
// plane. It brings up the DPDK dataplane (libupf_dp.so via cgo),
// terminates PFCP/N4 (TS 29.244) on UDP :8805, and drives the fast
// path from the SMF's Create/Update/Delete session rules.
//
// Statelessness: the UPF holds all session state in in-memory
// fast-path tables (no external store); on restart it comes up empty
// and the SMF re-establishes every session over N4. This is the
// implementation-plan "Pattern A" boundary — the UPF is stateful by
// nature, N4 is the statelessness seam, the (stateless) SMF is the
// authoritative anchor.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"log/slog"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/nrfreg"
	"github.com/makemytechnology/mmt-studio-core/nf/upf"
	"github.com/makemytechnology/mmt-studio-core/nf/upf/pfcp"
	"github.com/makemytechnology/mmt-studio-core/oam/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/runtimelimits"
)

func main() {
	// Size the Go runtime from the CONTAINER, not the machine: GOMEMLIMIT
	// and GOMAXPROCS from the cgroup, before anything allocates or starts
	// a goroutine. An explicit env setting still wins. See
	// platform/runtimelimits — the manifests used to carry a hand-kept
	// GOMEMLIMIT that drifted from the overlay's memory limit.
	//
	// The UPF passes a CEILING, unlike every other NF. Its session
	// state lives in the C dataplane, so the cgroup's memory is shared
	// between two allocators and only one of them reports to Go. At 90%
	// of the container the Go runtime is licensed to grow into the
	// space the dataplane needs; both stay "within budget" and the
	// kernel OOM-kills the pod. See goHeapCeiling.
	runtimelimits.ApplyWithMemoryCeiling(slog.Default(), goHeapCeiling())
	logger.InitWithControl(logger.MustConfigFromEnv("upf"))
	log := slog.Default().With("component", "upf")

	// 0. Can this container actually hold the session table it is
	//    configured for? Checked BEFORE Init, because Init is what
	//    allocates it.
	assertSessionTableFitsMemory(log)

	// 1. Bring up the DPDK dataplane (EAL + PktIO + session table).
	if err := upf.Default.Init(); err != nil {
		log.Error("upf: dataplane init failed", "err", err)
		os.Exit(1)
	}
	defer upf.Default.Shutdown()

	// 2. Host networking: N6 TUN device + routes for the UE IP pools
	//    (needs NET_ADMIN). Do not advertise a ready UPF without N6.
	ns := upf.NewNetSetup(config.OperatorString("UPF_TUN_NAME"))
	if !ns.Setup() {
		log.Error("upf: host network setup incomplete (need NET_ADMIN?) — refusing to serve PFCP without N6")
		os.Exit(1)
	}
	ns.ApplyTunAddresses()
	defer ns.Cleanup()

	// 3. TSN/TSC wiring (Rel-19): route the NW-TT's gate/MAC/PTP
	//    sinks into the C session table when the dataplane bridge
	//    supports it (TS 24.539, TS 23.501 §5.27/§5.28).
	dp := upf.Bridge()
	if tb, ok := dp.(upf.TSCGateBridge); ok {
		pfcp.SetTSCGateSink(func(imsi string, psi, tc uint8, baseNS, cycleNS uint64, gates []byte, durs []uint32) {
			if err := tb.SetTSCGate(imsi, psi, upf.TSCGateConfig{
				TrafficClass: tc, BaseTimeNS: baseNS, CycleTimeNS: cycleNS,
				GateStates: gates, DurationsNS: durs,
			}); err != nil {
				log.Warn("upf: TSC gate → dataplane", "err", err)
			}
		})
		pfcp.SetTSCMACSink(func(imsi string, psi uint8, mac [6]byte) {
			if err := tb.LearnMAC(imsi, psi, mac); err != nil {
				log.Warn("upf: MAC learn → dataplane", "err", err)
			}
		})
		pfcp.SetTSCPTPSink(func(imsi string, psi uint8, enable bool) {
			if err := tb.SetPTPSteering(imsi, psi, enable); err != nil {
				log.Warn("upf: PTP steering → dataplane", "err", err)
			}
		})
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 4. §7.5.8 Session Report consumer (async UPF→SMF reports).
	upf.StartReportConsumer(ctx)

	// 5. PFCP/N4 transport + handler. NewHandler self-registers with
	//    the transport; the hook drives the DPDK dataplane.
	addr := config.String("UPF_N4_ADDR", "")
	t, err := pfcp.NewTransport(addr)
	if err != nil {
		log.Error("upf: PFCP transport bind failed", "addr", addr, "err", err)
		os.Exit(1)
	}
	defer t.Close()
	n4IP := net.ParseIP(envOr("UPF_N4_NODE_IP", ""))
	n3IP := net.ParseIP(envOr("UPF_N3_IP", ""))
	if n4IP == nil || n3IP == nil || n4IP.IsLoopback() || n3IP.IsLoopback() {
		log.Error("upf: UPF_N4_NODE_IP and UPF_N3_IP must explicitly identify reachable non-loopback IPv4 endpoints")
		os.Exit(1)
	}
	h, err := pfcp.NewHandlerWithIPv4(t, upf.NewManagerHook(dp), n4IP, n3IP)
	if err != nil {
		log.Error("upf: invalid PFCP advertised endpoints", "err", err)
		os.Exit(1)
	}
	// COUNT THE TABLE THE HOOK ACTUALLY WRITES TO.
	//
	// NewManagerHook drives dp (the DPDK bridge) directly and never
	// touches upf.Manager's Go session map — which is what
	// Manager.SessionCount() returns, and therefore what the
	// session-table saturation gauge reported. It read 0 through a rung
	// that established 70,000 sessions, so the one gauge that could
	// have shown the UPF filling up instead showed 0.0% utilisation
	// right up to the OOM kill.
	upf.SetDataplaneSessionCounter(dp.SessionCount)
	// Forward dataplane-detected first-buffered-DL-packet events to
	// the SMF as §7.5.8.2 Downlink Data Reports (paging trigger,
	// TS 23.502 §4.2.3.3).
	upf.WireDLDRForwarding(h)
	upf.WireUsageReportForwarding(h)
	log.Info("upf: PFCP/N4 listening", "addr", addr)

	// 6. Probe + metrics HTTP surface (readiness = dataplane up;
	//    /metrics exposes the §7.5.8 report counters).
	go serveProbes(ctx, log)

	// 7. NRF registration (UPF fleet, Phase 2). Opt-in via
	//    UPF_NRF_ENDPOINT. The profile advertises what the SMF's UPF
	//    selection needs: N3 IP (ipv4Addresses), selection priority,
	//    served S-NSSAIs, and — via customInfo (round-tripped by the
	//    NRF as JSONB) — the N4 dial address, this UPF's UE-IP
	//    carve-out, and its served DNNs.
	reg, err := buildRegistrar(log)
	if err != nil {
		log.Error("upf: invalid NRF registration configuration", "err", err)
		os.Exit(1)
	}
	if reg != nil {
		if err := reg.Start(ctx); err != nil {
			log.Error("upf: NRF registration failed", "err", err)
			os.Exit(1)
		}
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("HTTP_SHUTDOWN_TIMEOUT"))
			defer cancel()
			_ = reg.Stop(sctx)
		}()
	}

	<-ctx.Done()
	log.Info("upf: shutting down")
}

// buildRegistrar assembles the UPF's NRF Registrar from explicit deployment
// data, or nil when NRF registration is deliberately disabled. When enabled,
// no DNN, S-NSSAI, address, priority or capacity value is invented.
func buildRegistrar(log *slog.Logger) (*nrfreg.Registrar, error) {
	nrfEP := envOr("UPF_NRF_ENDPOINT", "")
	if nrfEP == "" {
		return nil, nil
	}
	name := envOr("UPF_NAME", envOr("HOSTNAME", ""))
	if name == "" {
		return nil, errors.New("UPF_NAME or HOSTNAME is required when NRF registration is enabled")
	}
	// Deterministic instance id from the UPF name: re-registration
	// after a pod restart lands on the SAME profile row instead of
	// leaking a new instance per crash.
	instID := uuid.NewSHA1(uuid.NameSpaceURL, []byte("mmt-upf:"+name))
	if v := envOr("UPF_NF_INSTANCE_ID", ""); v != "" {
		parsed, err := uuid.Parse(v)
		if err != nil {
			return nil, fmt.Errorf("UPF_NF_INSTANCE_ID: %w", err)
		}
		instID = parsed
	}
	cli, err := nrfreg.New(nrfreg.Config{Endpoint: nrfEP, RequestTimeout: config.OperatorDuration("NRF_CLIENT_REQUEST_TIMEOUT")})
	if err != nil {
		return nil, fmt.Errorf("UPF_NRF_ENDPOINT: %w", err)
	}

	n3IP := envOr("UPF_N3_IP", "")
	if parsed := net.ParseIP(n3IP); parsed == nil || parsed.To4() == nil || parsed.IsLoopback() {
		return nil, errors.New("UPF_N3_IP must be an explicit reachable IPv4 address")
	}
	n4Adv := envOr("UPF_N4_ADVERTISE", "")
	if host, port, err := net.SplitHostPort(n4Adv); err != nil || host == "" || port == "" {
		return nil, errors.New("UPF_N4_ADVERTISE must be an explicit host:port")
	}
	ueCidr := envOr("UPF_UE_CIDR", "")
	if ip, network, err := net.ParseCIDR(ueCidr); err != nil || ip.To4() == nil || !ip.Equal(network.IP) {
		return nil, errors.New("UPF_UE_CIDR must be an explicit canonical IPv4 network")
	}
	dnnsRaw := envOr("UPF_DNNS", "")
	if dnnsRaw == "" {
		return nil, errors.New("UPF_DNNS is required when NRF registration is enabled")
	}
	dnns := strings.Split(dnnsRaw, ",")
	seenDNN := make(map[string]struct{}, len(dnns))
	for i := range dnns {
		dnns[i] = strings.TrimSpace(dnns[i])
		if !upf.ValidDNN(dnns[i]) {
			return nil, fmt.Errorf("UPF_DNNS contains invalid DNN %q", dnns[i])
		}
		if _, duplicate := seenDNN[dnns[i]]; duplicate {
			return nil, fmt.Errorf("UPF_DNNS contains duplicate DNN %q", dnns[i])
		}
		seenDNN[dnns[i]] = struct{}{}
	}
	var snssais []nrfreg.Snssai
	var snssaiStrs []string
	snssaisRaw := envOr("UPF_SNSSAIS", "")
	if snssaisRaw == "" {
		return nil, errors.New("UPF_SNSSAIS is required when NRF registration is enabled")
	}
	seenSNSSAI := make(map[string]struct{})
	for _, tok := range strings.Split(snssaisRaw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return nil, errors.New("UPF_SNSSAIS contains an empty entry")
		}
		sst, sd := tok, ""
		if i := strings.IndexByte(tok, '-'); i >= 0 {
			sst, sd = tok[:i], tok[i+1:]
		}
		n, err := strconv.Atoi(sst)
		if err != nil || n < 1 || n > 255 {
			return nil, fmt.Errorf("UPF_SNSSAIS contains invalid SST %q", sst)
		}
		if sd != "" {
			if len(sd) != 6 {
				return nil, fmt.Errorf("UPF_SNSSAIS contains invalid SD %q", sd)
			}
			if _, err := strconv.ParseUint(sd, 16, 24); err != nil || strings.EqualFold(sd, "ffffff") {
				return nil, fmt.Errorf("UPF_SNSSAIS contains invalid SD %q", sd)
			}
			sd = strings.ToUpper(sd)
		}
		canonical := strconv.Itoa(n)
		if sd != "" {
			canonical += "-" + sd
		}
		if _, duplicate := seenSNSSAI[canonical]; duplicate {
			return nil, fmt.Errorf("UPF_SNSSAIS contains duplicate S-NSSAI %q", canonical)
		}
		seenSNSSAI[canonical] = struct{}{}
		snssais = append(snssais, nrfreg.Snssai{Sst: n, Sd: sd})
		snssaiStrs = append(snssaiStrs, canonical)
	}
	prof := &nrfreg.Profile{
		NfInstanceId: instID,
		NfType:       "UPF",
		NfStatus:     "REGISTERED",
		CustomInfo: map[string]any{
			"name":    name,
			"n4Addr":  n4Adv,
			"ueCidr":  ueCidr,
			"dnns":    dnns,
			"snssais": snssaiStrs,
		},
	}
	addrs := []string{n3IP}
	prof.Ipv4Addresses = &addrs
	prof.SNssais = &snssais
	if raw := envOr("UPF_NF_PRIORITY", ""); raw != "" {
		prio, err := strconv.Atoi(raw)
		if err != nil || prio < 0 || prio > 65535 {
			return nil, errors.New("UPF_NF_PRIORITY must be an integer in 0..65535")
		}
		prof.Priority = &prio
	}
	if raw := envOr("UPF_NRF_HEARTBEAT_SECONDS", ""); raw != "" {
		hbt, err := strconv.Atoi(raw)
		if err != nil || hbt <= 0 {
			return nil, errors.New("UPF_NRF_HEARTBEAT_SECONDS must be a positive integer")
		}
		prof.HeartBeatTimer = &hbt
	}
	reg, err := nrfreg.NewRegistrar(nrfreg.RegistrarConfig{Client: cli, Profile: prof, Logger: log})
	if err != nil {
		return nil, fmt.Errorf("build NRF registrar: %w", err)
	}
	log.Info("upf: NRF fleet profile prepared",
		"name", name, "nfInstanceId", instID, "n4", n4Adv, "n3", n3IP,
		"ueCidr", ueCidr, "dnns", strings.Join(dnns, ","))
	return reg, nil
}

// serveProbes runs the readiness/liveness + metrics endpoints.
func serveProbes(ctx context.Context, log *slog.Logger) {
	// Control-plane saturation: session table vs UPF_MAX_SESSIONS,
	// CommitSession in-flight + tail latency (nf/upf/saturation.go).
	sat := upf.NewSaturation(upf.Default)
	mux := http.NewServeMux()
	mux.Handle("GET /saturation", saturation.Handler(sat.Reg))
	mux.Handle("/debug/log/", http.StripPrefix("/debug/log", logger.DebugHandler()))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if upf.Default.Running() {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		for name, v := range upf.ReportCounters() {
			// Prometheus text exposition; report counters (TS 29.244 §7.5.8).
			_, _ = w.Write([]byte(metricName(name) + " " + strconv.FormatInt(v, 10) + "\n"))
		}
	})
	// Read-only view of the active PDU sessions and the PFCP rules the
	// SMF has installed (PDR/FAR/QER/URR, TS 29.244) — for the OSS
	// session/PDR viewer. Never mutates the dataplane.
	mux.HandleFunc("GET /api/upf/sessions", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"running":  upf.Default.Running(),
			"sessions": sessionViews(upf.Default.AllSessions()),
		})
	})
	// Read-only data-plane I/O counters (UL/DL packets+bytes, and the
	// per-reason drop buckets: dropped / metered / no_session / gtpu_errors).
	// Powers the core live dashboard and lets an operator see exactly where
	// user-plane packets go (e.g. a decap/forward drop shows up as ul_dropped
	// while N3 InDatagrams keep climbing). Never mutates the dataplane.
	mux.HandleFunc("GET /api/upf/iostats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(upf.Default.GetIOStats())
	})
	srv := &http.Server{
		Addr:              config.String("UPF_PROBE_ADDR", ""),
		Handler:           mux,
		ReadHeaderTimeout: config.OperatorDuration("HTTP_READ_HEADER_TIMEOUT"),
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("HTTP_SHUTDOWN_TIMEOUT"))
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Error("upf: probe server", "err", err)
	}
}

// bytesPerSession is what one session costs in dataplane tables:
// session pool + rte_hash + QER/session meters + TEID map.
//
// Not a guess — it is the rate the 1M overlay already sizes hugepages
// by. UPF_DPDK_MEM_MB 10304 for UPF_MAX_SESSIONS 524288 is 20,608 bytes
// per session, so the same arithmetic that provisions the pmd anchor
// decides here whether the socket anchor can survive.
const bytesPerSession = 20608

// dataplaneHeadroom is the fixed allocation on top of the per-session
// tables (mbuf pool, rings, EAL internals). 64 MiB matches the overlay's
// "x 20 KB + 64 MB headroom".
const dataplaneHeadroom = 64 << 20

// assertSessionTableFitsMemory refuses to start a UPF whose session
// table cannot fit the memory the kernel will grant it.
//
// # THE FAILURE THIS REPLACES
//
// The 1M overlay raises UPF_MAX_SESSIONS to 524,288 on BOTH anchors,
// and raises hugepages + UPF_DPDK_MEM_MB on only one — because only one
// is a Deployment named "upf". The other anchor runs UPF_MODE=socket
// with UPF_EAL_EXTRA_ARGS=--no-huge, so its identically-sized tables
// come out of ordinary container memory against an unchanged 4Gi limit:
// ~10.3 GiB of tables into 4 GiB.
//
// Nothing failed at boot. The anchor came up, served PFCP for two and a
// half hours, and was OOM-killed mid-rung — three times — each kill
// discarding its whole session table. The pmd anchor beside it, with
// the same session count and hugepages to hold it, ran the same period
// with zero restarts. The rung read 68.9% success and looked like a
// core capacity ceiling; it was one manifest missing one patch.
//
// A config knob and the memory that holds it are one decision. This
// makes them fail as one, at boot, naming both.
func assertSessionTableFitsMemory(log *slog.Logger) {
	maxSessions := int64(0)
	if v := strings.TrimSpace(os.Getenv("UPF_MAX_SESSIONS")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			maxSessions = n
		}
	}
	if maxSessions <= 0 {
		return // unset: the dataplane's own default, not our business
	}

	// Hugepage-backed tables are charged to the hugepages cgroup, which
	// is provisioned separately and is NOT what memory.max bounds. Only
	// the no-huge path competes with the Go heap for container memory.
	eal := os.Getenv("UPF_EAL_EXTRA_ARGS")
	noHuge := strings.Contains(eal, "--no-huge") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("UPF_MODE")), "socket")
	if !noHuge {
		return
	}

	limit, ok := runtimelimits.ContainerMemoryLimit()
	if !ok {
		return // no cgroup limit to breach
	}

	need := maxSessions*bytesPerSession + dataplaneHeadroom + goHeapCeiling()
	if need <= limit {
		return
	}
	log.Error("upf: session table cannot fit this container's memory — refusing to start",
		"upfMaxSessions", maxSessions,
		"mode", os.Getenv("UPF_MODE"),
		"hugepagesBacked", false,
		"bytesPerSession", bytesPerSession,
		"requiredBytes", need,
		"containerMemoryLimitBytes", limit,
		"shortfallBytes", need-limit,
		"fix", "raise this deployment's memory limit to at least the required bytes, "+
			"or lower UPF_MAX_SESSIONS, or give it hugepages and UPF_MODE=pmd. "+
			"Starting anyway means an OOM kill under load, hours later, "+
			"which reads as a network fault rather than as this misconfiguration.")
	os.Exit(1)
}

// defaultGoHeapCeiling bounds the UPF's Go heap independently of the
// container limit.
//
// Sized from measurement, not from the container: under a 400/s PDU
// rung the loaded UPF's Go heap held 326MB and an idle one 30MB. 1 GiB
// is ~3x the observed working set, which is headroom for a heap, and a
// small fraction of a multi-GiB container, which is the point — the
// rest belongs to the C dataplane's session tables.
//
// Raise it with UPF_GO_HEAP_LIMIT_BYTES if a deployment genuinely needs
// a larger Go heap; that is a decision, and it is logged as one.
const defaultGoHeapCeiling = 1 << 30

func goHeapCeiling() int64 {
	if v := strings.TrimSpace(os.Getenv("UPF_GO_HEAP_LIMIT_BYTES")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return defaultGoHeapCeiling
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// metricName maps a pm counter name ("UPF.ReportDLDR") to a
// Prometheus-safe metric name.
func metricName(name string) string {
	return "upf_" + strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(name, "UPF."), ".", "_"))
}

// ── PDU-session / PFCP-rule view (read-only, for the OSS viewer) ────────

type pdrView struct {
	PDRID      uint16 `json:"pdrId"`
	Precedence uint32 `json:"precedence"`
	PDISource  uint8  `json:"pdiSource"` // 0=UL(access), 1=DL(core)
	QFI        uint8  `json:"qfi"`
	FARID      uint32 `json:"farId"`
	QERID      uint32 `json:"qerId,omitempty"`
	URRID      uint32 `json:"urrId,omitempty"`
	SDFRules   string `json:"sdfRules,omitempty"`
}

type farView struct {
	FARID    uint32 `json:"farId"`
	Action   uint8  `json:"action"`
	DstIface uint8  `json:"dstIface"`
	TEID     uint32 `json:"teid,omitempty"`
	PeerAddr string `json:"peerAddr,omitempty"`
}

type qerView struct {
	QERID  uint32 `json:"qerId"`
	QFI    uint8  `json:"qfi"`
	GateUL uint8  `json:"gateUl"`
	GateDL uint8  `json:"gateDl"`
	MBRUL  uint64 `json:"mbrUl"`
	MBRDL  uint64 `json:"mbrDl"`
	GBRUL  uint64 `json:"gbrUl"`
	GBRDL  uint64 `json:"gbrDl"`
}

type urrView struct {
	URRID uint32 `json:"urrId"`
	VolUL uint64 `json:"volUl"`
	VolDL uint64 `json:"volDl"`
	PktUL uint64 `json:"pktUl"`
	PktDL uint64 `json:"pktDl"`
}

type sessionView struct {
	IMSI         string    `json:"imsi"`
	PDUSessionID uint8     `json:"pduSessionId"`
	DNN          string    `json:"dnn"`
	SST          uint8     `json:"sst"`
	SD           uint32    `json:"sd"`
	UEAddr       string    `json:"ueAddr"`
	PDNType      uint8     `json:"pdnType"`
	PDRs         []pdrView `json:"pdrs"`
	FARs         []farView `json:"fars"`
	QERs         []qerView `json:"qers"`
	URRs         []urrView `json:"urrs"`
}

func ipv4(a uint32) string {
	if a == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(a>>24), byte(a>>16), byte(a>>8), byte(a))
}

func sessionViews(sessions []*upf.Session) []sessionView {
	out := make([]sessionView, 0, len(sessions))
	for _, s := range sessions {
		v := sessionView{
			IMSI:         s.IMSI,
			PDUSessionID: s.PDUSessionID,
			DNN:          s.DNN,
			SST:          s.SST,
			SD:           s.SD,
			UEAddr:       ipv4(s.UEAddr),
			PDNType:      s.PDNType,
			PDRs:         make([]pdrView, 0, len(s.PDRs)),
			FARs:         make([]farView, 0, len(s.FARs)),
			QERs:         make([]qerView, 0, len(s.QERs)),
			URRs:         make([]urrView, 0, len(s.URRs)),
		}
		for _, p := range s.PDRs {
			v.PDRs = append(v.PDRs, pdrView{
				PDRID: p.PDRID, Precedence: p.Precedence, PDISource: p.PDISource,
				QFI: p.QFI, FARID: p.FARID, QERID: p.QERID, URRID: p.URRID, SDFRules: p.SDFRules,
			})
		}
		for _, f := range s.FARs {
			v.FARs = append(v.FARs, farView{
				FARID: f.FARID, Action: f.Action, DstIface: f.DstIface, TEID: f.TEID, PeerAddr: ipv4(f.PeerAddr),
			})
		}
		for _, q := range s.QERs {
			v.QERs = append(v.QERs, qerView{
				QERID: q.QERID, QFI: q.QFI, GateUL: q.GateUL, GateDL: q.GateDL,
				MBRUL: q.MBRUL, MBRDL: q.MBRDL, GBRUL: q.GBRUL, GBRDL: q.GBRDL,
			})
		}
		for _, u := range s.URRs {
			v.URRs = append(v.URRs, urrView{
				URRID: u.URRID, VolUL: u.VolUL, VolDL: u.VolDL, PktUL: u.PktUL, PktDL: u.PktDL,
			})
		}
		out = append(out, v)
	}
	return out
}
