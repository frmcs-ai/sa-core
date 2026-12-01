// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gui

// The block model behind the OAM console. Each Block is a network function
// (or substrate element) rendered as a left-pane entry; the right pane
// shows its Overview / Config / FM / KPI / Interfaces.
//
// Identity fields (group, kind, sbiPath, interfaces, specs, state) are
// grounded in the codebase and docs/features. The Config / Alarms / KPIs
// are SAMPLE OAM data — in a live deployment the OSS/BSS management plane
// (TS 28.5xx PM/FM/CM) populates them; here they seed a working console
// and demonstrate the read (FM/KPI) + write (CM/config) surfaces.

// KV is one configuration item (CM). Editable ones accept a PUT.
type KV struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	Editable bool   `json:"editable"`
	Note     string `json:"note,omitempty"`
}

// Alarm is one fault-management record (FM, TS 28.532/28.545).
type Alarm struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // critical | major | minor | warning
	Name     string `json:"name"`
	Detail   string `json:"detail"`
	Raised   string `json:"raised"`
	Cleared  bool   `json:"cleared"`
}

// KPI is one performance counter (PM, TS 28.552/28.554).
type KPI struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Unit  string `json:"unit"`
	Spec  string `json:"spec,omitempty"`
}

// Iface is one reference point the NF terminates.
type Iface struct {
	Name     string `json:"name"`
	Peer     string `json:"peer"`
	Protocol string `json:"protocol"`
	Spec     string `json:"spec"`
}

// LiveInfo records whether a block's status/KPIs/alarms came from a live
// scrape of the NF's /readyz + /metrics, or from the seeded sample data.
type LiveInfo struct {
	Source  string `json:"source"`            // "live" | "sample"
	OK      bool   `json:"ok"`                // last scrape reachable
	At      string `json:"at,omitempty"`      // RFC3339 of last scrape
	Probe   string `json:"probe,omitempty"`   // /readyz URL polled
	Metrics string `json:"metrics,omitempty"` // /metrics URL polled
	Detail  string `json:"detail,omitempty"`  // e.g. unreachable reason
}

// Block is a network function / substrate element.
type Block struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Full       string    `json:"full"`
	Group      string    `json:"group"`
	Kind       string    `json:"kind"`
	Replicas   int       `json:"replicas"`
	SBIPath    string    `json:"sbiPath"`
	State      string    `json:"state"`
	Status     string    `json:"status"` // up | degraded | down
	Desc       string    `json:"desc"`
	Specs      []string  `json:"specs"`
	Interfaces []Iface   `json:"interfaces"`
	Config     []KV      `json:"config"`
	Alarms     []Alarm   `json:"alarms"`
	KPIs       []KPI     `json:"kpis"`
	Live       *LiveInfo `json:"live,omitempty"`
}

// cfg/kpi/al helpers keep the catalogue literal readable.
func cfg(k, v string, e bool) KV   { return KV{Key: k, Value: v, Editable: e} }
func kpi(n, v, u, s string) KPI    { return KPI{Name: n, Value: v, Unit: u, Spec: s} }
func iff(n, p, pr, s string) Iface { return Iface{Name: n, Peer: p, Protocol: pr, Spec: s} }
func al(id, sev, n, d, t string) Alarm {
	return Alarm{ID: id, Severity: sev, Name: n, Detail: d, Raised: t}
}

// commonCM returns the config every NF shares.
func commonCM(replicas int, store string) []KV {
	c := []KV{
		cfg("LOG_LEVEL", "info", true),
		cfg("LOG_FORMAT", "json", true),
		cfg("REPLICAS", itoa(replicas), true),
		cfg("NRF_URI", "http://nrf.mmt-5gc.svc:8080", true),
	}
	if store != "" {
		c = append(c, cfg("STATE_BACKEND", store, false))
	}
	return c
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// Catalog is the grounded set of blocks. Groups order the left pane.
func Catalog() []Block {
	b := []Block{
		{
			ID: "amf", Name: "AMF", Full: "Access & Mobility Management Function",
			Group: "Access & Mobility", Kind: "Deployment", Replicas: 2,
			SBIPath: "/namf-comm/v1", State: "UDSF (amf/ue-ctx) + etcd (scheduler)", Status: "up",
			Desc:  "Terminates N1/N2, runs 5GMM registration + 5G-AKA, NAS security, and slice selection; every FSM transition is written to UDSF so any replica resumes.",
			Specs: []string{"TS 29.518", "TS 24.501", "TS 38.413", "TS 33.501"},
			Interfaces: []Iface{
				iff("N1 (NAS)", "UE", "5GMM/5GSM", "TS 24.501"),
				iff("N2 (NGAP)", "gNB", "SCTP", "TS 38.413"),
				iff("Nausf", "AUSF", "HTTP/2 SBI", "TS 29.509"),
				iff("Nnssf", "NSSF", "HTTP/2 SBI", "TS 29.531"),
				iff("Nsmf", "SMF", "HTTP/2 SBI", "TS 29.502"),
			},
			Config: append(commonCM(2, "UDSF + etcd"),
				cfg("AMF_SCTP_ADDR", "172.30.0.10:38412", true),
				cfg("T3560_SECONDS", "6", true),
				cfg("T3550_SECONDS", "6", true)),
			Alarms: []Alarm{
				al("amf-1", "minor", "T3560 retransmit rate elevated", "Auth-Request retransmits above 2% over 5m — check RAN latency.", "2026-07-09T05:41:12Z"),
			},
			KPIs: []KPI{
				kpi("RM.RegReqNbr", "1284", "reg/5m", "TS 28.552 §5.1.1.1"),
				kpi("RM.RegSuccRate", "99.4", "%", "TS 28.554 §6.2"),
				kpi("Registered subscribers", "9 812", "UE", "TS 28.552"),
				kpi("SBI p99 latency", "18", "ms", "—"),
			},
		},
		{
			ID: "ausf", Name: "AUSF", Full: "Authentication Server Function",
			Group: "Auth & Subscriber", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nausf-auth/v1", State: "UDSF (ausf/auth-ctx, TTL 30s)", Status: "up",
			Desc:       "5G-AKA authentication server: derives HXRES*/KSEAF, verifies RES*, one-shot auth context in UDSF.",
			Specs:      []string{"TS 29.509", "TS 33.501"},
			Interfaces: []Iface{iff("Nudm", "UDM", "HTTP/2 SBI", "TS 29.503")},
			Config:     commonCM(2, "UDSF"),
			KPIs: []KPI{
				kpi("Auth success rate", "99.8", "%", "TS 28.554"),
				kpi("Auth-failures", "3", "/5m", "TS 33.501 §6.1.3.2"),
				kpi("Sync-failure (AUTS)", "1", "/5m", "TS 33.501 §6.1.3.3"),
			},
		},
		{
			ID: "udm", Name: "UDM", Full: "Unified Data Management",
			Group: "Auth & Subscriber", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nudm-ueau · /nudm-sdm · /nudm-uecm", State: "delegates to UDR", Status: "up",
			Desc:       "UEAU vector generation (Milenage), subscription data (SDM), UE context (UECM). Stateless — reads/writes UDR.",
			Specs:      []string{"TS 29.503"},
			Interfaces: []Iface{iff("Nudr", "UDR", "HTTP/2 SBI", "TS 29.504")},
			Config:     commonCM(2, ""),
			KPIs:       []KPI{kpi("GenerateAuthData", "1284", "/5m", "TS 29.503 §5.4.2"), kpi("SDM reads", "4102", "/5m", "—")},
		},
		{
			ID: "udr", Name: "UDR", Full: "Unified Data Repository",
			Group: "Auth & Subscriber", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nudr-dr/v1", State: "Postgres (mmt_udr)", Status: "up",
			Desc:       "Subscription + authentication data repository backed by Postgres.",
			Specs:      []string{"TS 29.504", "TS 29.505"},
			Interfaces: []Iface{iff("Sql", "Postgres", "TCP/5432", "—")},
			Config:     append(commonCM(2, "Postgres"), cfg("PG_DSN", "postgres://udr@postgres/mmt_udr", false)),
			KPIs:       []KPI{kpi("Query rate", "5386", "/5m", "—"), kpi("Pool in-use", "12/32", "conn", "—")},
		},
		{
			ID: "udsf", Name: "UDSF", Full: "Unstructured Data Storage Function",
			Group: "Auth & Subscriber", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nudsf-dr/v1", State: "Valkey", Status: "up",
			Desc:       "Realm-scoped state store (Nudsf) fronting Valkey — the stateless-CNF hinge every NF persists to.",
			Specs:      []string{"TS 29.598"},
			Interfaces: []Iface{iff("Resp", "Valkey", "RESP/6379", "—")},
			Config:     append(commonCM(2, "Valkey"), cfg("VALKEY_ADDR", "valkey.mmt-5gc.svc:6379", true)),
			KPIs:       []KPI{kpi("Records", "31 204", "rec", "—"), kpi("Put/Get p99", "3", "ms", "—")},
		},
		{
			ID: "smf", Name: "SMF", Full: "Session Management Function",
			Group: "Session & User Plane", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nsmf-pdusession/v1", State: "UDSF (smf/sm-contexts) + Postgres (mmt_smf)", Status: "up",
			Desc:  "PDU session lifecycle: IPAM, SM policy (PCF), charging (CHF), and N4/PFCP to the UPF. SM context in UDSF for pod-kill failover.",
			Specs: []string{"TS 29.502", "TS 29.244"},
			Interfaces: []Iface{
				iff("N4 (PFCP)", "UPF", "UDP/8805", "TS 29.244"),
				iff("Npcf", "PCF", "HTTP/2 SBI", "TS 29.512"),
				iff("Nchf", "CHF", "HTTP/2 SBI", "TS 32.291"),
				iff("Namf", "AMF", "HTTP/2 SBI", "TS 29.518"),
			},
			Config: append(commonCM(2, "UDSF + Postgres"),
				cfg("SMF_UPF_N4_ADDR", "upf.mmt-5gc.svc:8805", true),
				cfg("UE_POOL_CIDR", "10.45.0.0/16", true)),
			Alarms: []Alarm{
				al("smf-1", "warning", "N4 heartbeat jitter", "PFCP heartbeat RTT to UPF above 50ms.", "2026-07-09T05:58:03Z"),
			},
			KPIs: []KPI{
				kpi("Active PDU sessions", "8 640", "sess", "TS 28.552 §5.3"),
				kpi("Est. success rate", "99.6", "%", "TS 28.554"),
				kpi("Est. attempts", "742", "/5m", "—"),
			},
		},
		{
			ID: "upf", Name: "UPF", Full: "User Plane Function",
			Group: "Session & User Plane", Kind: "Pattern A · single replica (Recreate)", Replicas: 1,
			SBIPath: "N4 :8805 (no SBI)", State: "pod-local (DPDK session table)", Status: "degraded",
			Desc:  "cgo + DPDK user plane. N3 GTP-U ↔ N6. Stateful anchor (Pattern A): sessions in fast-path memory; SMF re-establishes from UDSF on restart.",
			Specs: []string{"TS 29.244", "TS 29.281"},
			Interfaces: []Iface{
				iff("N3 (GTP-U)", "gNB", "UDP/2152", "TS 29.281"),
				iff("N4 (PFCP)", "SMF", "UDP/8805", "TS 29.244"),
				iff("N6", "Data Network", "IP", "—"),
			},
			Config: []KV{
				cfg("LOG_LEVEL", "info", true),
				cfg("UPF_N3_IP", "172.30.0.20", true),
				cfg("UPF_EAL_ARGS", "--no-huge --file-prefix=upf", false),
				cfg("HUGEPAGES_2Mi", "1024", true),
			},
			Alarms: []Alarm{
				al("upf-1", "major", "Hugepage pressure", "Free 2Mi hugepages below 10% — DL buffering may drop.", "2026-07-09T05:36:44Z"),
			},
			KPIs: []KPI{
				kpi("N3 throughput UL", "3.9", "Gbps", "TS 28.552 §5.4"),
				kpi("N3 throughput DL", "11.2", "Gbps", "TS 28.552 §5.4"),
				kpi("Active N4 sessions", "8 640", "sess", "—"),
				kpi("Packet drop", "0.02", "%", "—"),
			},
		},
		{
			ID: "pcf", Name: "PCF", Full: "Policy Control Function",
			Group: "Session & User Plane", Kind: "Deployment", Replicas: 2,
			SBIPath: "/npcf-smpolicycontrol · /npcf-policyauthorization · /npcf-ue-policy-control", State: "UDSF (pcf/*)", Status: "up",
			Desc:       "SM policy (SMF), policy authorization (AF/TSN-AF), and UE policy / URSP — YAML rule engine, associations in UDSF.",
			Specs:      []string{"TS 29.512", "TS 29.514", "TS 29.525"},
			Interfaces: []Iface{iff("Nudr", "UDR", "HTTP/2 SBI", "TS 29.519")},
			Config:     commonCM(2, "UDSF"),
			KPIs:       []KPI{kpi("SM policy assoc", "8 640", "assoc", "—"), kpi("App-sessions", "312", "sess", "TS 29.514")},
		},
		{
			ID: "nrf", Name: "NRF", Full: "NF Repository Function",
			Group: "Discovery & Slicing", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nnrf-nfm · /nnrf-disc", State: "Postgres (nf_profiles)", Status: "up",
			Desc:       "NF registration + discovery. Registry of profiles with heartbeat; the fabric every NF registers with and discovers peers through.",
			Specs:      []string{"TS 29.510"},
			Interfaces: []Iface{iff("Sql", "Postgres", "TCP/5432", "—")},
			Config:     append(commonCM(2, "Postgres"), cfg("HEARTBEAT_SECONDS", "10", true)),
			KPIs:       []KPI{kpi("Registered NFs", "24", "NF", "TS 29.510"), kpi("Discovery rate", "980", "/5m", "—")},
		},
		{
			ID: "nssf", Name: "NSSF", Full: "Network Slice Selection Function",
			Group: "Discovery & Slicing", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nnssf-nsselection/v2", State: "file (YAML policy, stateless)", Status: "up",
			Desc:   "Slice selection at registration — pure policy (allowed = rule ∩ subscribed); no peer calls.",
			Specs:  []string{"TS 29.531"},
			Config: append(commonCM(2, "stateless"), cfg("NSSF_POLICY_PATH", "/etc/nssf/policy.yaml", true)),
			KPIs:   []KPI{kpi("NSSelection", "1284", "/5m", "TS 29.531"), kpi("403 no-slice", "2", "/5m", "§6.1.7.3")},
		},
		{
			ID: "nsacf", Name: "NSACF", Full: "Network Slice Admission Control Function",
			Group: "Discovery & Slicing", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nnsacf-nsac/v1", State: "UDSF (nsacf/slice-counters)", Status: "up",
			Desc:   "Per-slice distinct-UE admission control; ceiling enforced cluster-wide from UDSF.",
			Specs:  []string{"TS 29.536", "TS 23.501 §5.15.11"},
			Config: append(commonCM(2, "UDSF"), cfg("NSACF_MAX_UES_PER_SLICE", "32", true)),
			KPIs:   []KPI{kpi("Admitted UEs (eMBB)", "28/32", "UE", "TS 29.536"), kpi("MAX_NBR_UE_REACHED", "4", "/5m", "§6.1.6.3")},
		},
		{
			ID: "chf", Name: "CHF", Full: "Charging Function",
			Group: "Charging & Exposure", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nchf-convergedcharging/v3", State: "UDSF (chf/charging-data, cdrs)", Status: "up",
			Desc:       "Converged online charging: per-rating-group quota grant/account/report, final CDR.",
			Specs:      []string{"TS 32.290", "TS 32.291", "TS 32.255"},
			Interfaces: []Iface{iff("Nchf", "SMF (consumer)", "HTTP/2 SBI", "TS 32.291")},
			Config:     commonCM(2, "UDSF"),
			KPIs:       []KPI{kpi("Charging sessions", "8 640", "sess", "—"), kpi("QUOTA_LIMIT_REACHED", "17", "/5m", "§6.1.6.3.14"), kpi("CDRs written", "512", "/5m", "TS 32.291 §6.1")},
		},
		{
			ID: "af", Name: "AF", Full: "Application Function",
			Group: "Charging & Exposure", Kind: "Deployment", Replicas: 2,
			SBIPath: "/naf-session/v1 (app-facing)", State: "UDSF (af/af-sessions)", Status: "up",
			Desc:       "Turns an application QoS request into an Npcf_PolicyAuthorization app-session on the PCF.",
			Specs:      []string{"TS 29.514"},
			Interfaces: []Iface{iff("Npcf", "PCF", "HTTP/2 SBI", "TS 29.514")},
			Config:     commonCM(2, "UDSF"),
			KPIs:       []KPI{kpi("AF sessions", "312", "sess", "—")},
		},
		{
			ID: "gmlc", Name: "GMLC", Full: "Gateway Mobile Location Centre",
			Group: "Location", Kind: "Deployment", Replicas: 2,
			SBIPath: "/ngmlc-loc/v1", State: "UDSF (gmlc/loc-update-subs)", Status: "up",
			Desc:   "LCS entry point (ProvideLocation); routes toward AMF/LMF (target slice).",
			Specs:  []string{"TS 29.515", "TS 23.273"},
			Config: commonCM(2, "UDSF"),
			KPIs:   []KPI{kpi("ProvideLocation", "96", "/5m", "TS 29.515")},
		},
		{
			ID: "lmf", Name: "LMF", Full: "Location Management Function",
			Group: "Location", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nlmf-loc/v1", State: "stateless", Status: "up",
			Desc:   "Positioning engine (E-CID, Multi-RTT, TDOA, AoA/AoD, A-GNSS) — measurements in, GAD estimate out.",
			Specs:  []string{"TS 29.572", "TS 38.305"},
			Config: commonCM(2, "stateless"),
			KPIs:   []KPI{kpi("DetermineLocation", "88", "/5m", "TS 29.572"), kpi("Fix uncertainty p50", "12", "m", "TS 38.305 §8")},
		},
		{
			ID: "smsf", Name: "SMSF", Full: "SMS Function",
			Group: "Messaging", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nsmsf-sms/v2", State: "UDSF (smsf/sm-contexts, sms-log)", Status: "up",
			Desc:       "SMS over NAS — CP/RP/SMS-SUBMIT codec; MO relay with UE context in UDSF.",
			Specs:      []string{"TS 29.540", "TS 24.011", "TS 23.040"},
			Interfaces: []Iface{iff("Namf", "AMF", "HTTP/2 SBI", "TS 29.518")},
			Config:     commonCM(2, "UDSF"),
			KPIs:       []KPI{kpi("MO SMS", "204", "/5m", "TS 29.540")},
		},
		{
			ID: "tsctsf", Name: "TSCTSF", Full: "Time-Sensitive Comm & Time-Sync Function",
			Group: "TSN / TSC", Kind: "Deployment", Replicas: 2,
			SBIPath: "/ntsctsf-time-sync · /ntsctsf-qos-tscai", State: "UDSF (tsctsf/*)", Status: "up",
			Desc:   "Time-synchronization exposure + TSC QoS assistance (PCF fan-out is a later slice).",
			Specs:  []string{"TS 29.565", "TS 23.501 §5.27"},
			Config: commonCM(2, "UDSF"),
			KPIs:   []KPI{kpi("Time-sync subs", "6", "sub", "TS 29.565")},
		},
		{
			ID: "tsnaf", Name: "TSN-AF", Full: "TSN Application Function",
			Group: "TSN / TSC", Kind: "Deployment", Replicas: 2,
			SBIPath: "/ntsnaf-bridge/v1 (app-facing)", State: "UDSF (tsnaf/bridge-sessions)", Status: "up",
			Desc:       "802.1Qcc bridge management → 5GS QoS via Npcf_PolicyAuthorization.",
			Specs:      []string{"TS 23.501 §5.28", "TS 29.514", "IEEE 802.1Qcc"},
			Interfaces: []Iface{iff("Npcf", "PCF", "HTTP/2 SBI", "TS 29.514")},
			Config:     commonCM(2, "UDSF"),
			KPIs:       []KPI{kpi("Bridges", "4", "bridge", "—")},
		},
		{
			ID: "n3iwf", Name: "N3IWF", Full: "Non-3GPP Interworking Function",
			Group: "Non-3GPP Access", Kind: "Pattern A · single replica", Replicas: 1,
			SBIPath: "IKEv2 :500/4500 (no SBI)", State: "pod-local (ctx.Manager)", Status: "up",
			Desc:  "Untrusted non-3GPP access — IKEv2/EAP-5G/ESP, N2 to AMF, ESP↔GTP-U user plane. Pattern A (SA state pod-local).",
			Specs: []string{"TS 24.502", "TS 33.501", "RFC 7296"},
			Interfaces: []Iface{
				iff("NWu (IKEv2)", "UE", "UDP/500,4500", "RFC 7296"),
				iff("N2 (NGAP)", "AMF", "SCTP", "TS 38.413"),
				iff("N3 (GTP-U)", "UPF", "UDP/2152", "TS 29.281"),
			},
			Config: []KV{cfg("LOG_LEVEL", "info", true), cfg("IKE_LISTEN", "0.0.0.0:500", true), cfg("INNER_IP_CIDR", "10.60.0.0/16", true)},
			KPIs:   []KPI{kpi("IKE SAs", "142", "SA", "—"), kpi("Child SAs", "204", "SA", "—")},
		},
		{
			ID: "nwdaf", Name: "NWDAF", Full: "Network Data Analytics Function",
			Group: "Analytics & Data Fabric", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nnwdaf-analyticsinfo · /nnwdaf-eventssubscription · /nnwdaf-mlmodelprovision", State: "UDSF (nwdaf/*)", Status: "up",
			Desc:       "AnLF + MTLF: NF/slice load and energy-efficiency analytics; ML-model provisioning.",
			Specs:      []string{"TS 23.288", "TS 28.554"},
			Interfaces: []Iface{iff("Ndccf", "DCCF", "HTTP/2 SBI", "TS 29.574")},
			Config:     commonCM(2, "UDSF"),
			KPIs:       []KPI{kpi("NF_LOAD (mean)", "63", "%", "TS 23.288 §6.5"), kpi("NF_EE", "1.8", "Mbit/J", "TS 28.554 §6.7"), kpi("Analytics served", "410", "/5m", "—")},
		},
		{
			ID: "dccf", Name: "DCCF", Full: "Data Collection Coordination Function",
			Group: "Analytics & Data Fabric", Kind: "Deployment", Replicas: 2,
			SBIPath: "/ndccf-datamanagement/v1", State: "UDSF (dccf/collected-data)", Status: "up",
			Desc:   "Collect-once-per-subject hub; feeds NWDAF and the MFAF fan-out.",
			Specs:  []string{"TS 29.574"},
			Config: commonCM(2, "UDSF"),
			KPIs:   []KPI{kpi("Subjects", "26", "subj", "—"), kpi("Samples/window", "5 200", "smp", "—")},
		},
		{
			ID: "mfaf", Name: "MFAF", Full: "Messaging Framework Adaptor Function",
			Group: "Analytics & Data Fabric", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nmfaf-3dadatamanagement/v1", State: "UDSF (mfaf/configurations)", Status: "up",
			Desc:   "Fan-out adaptor — one datum → many consumers (collect once, deliver to many).",
			Specs:  []string{"TS 29.576"},
			Config: commonCM(2, "UDSF"),
			KPIs:   []KPI{kpi("Configurations", "8", "cfg", "—"), kpi("Notify fan-out", "1 020", "/5m", "§5.2.6.2")},
		},
		{
			ID: "adrf", Name: "ADRF", Full: "Analytics Data Repository Function",
			Group: "Analytics & Data Fabric", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nadrf-datamanagement/v1", State: "UDSF (adrf/data-store-records)", Status: "up",
			Desc:   "Durable store for collected + produced analytics (training / inference replay).",
			Specs:  []string{"TS 29.575"},
			Config: commonCM(2, "UDSF"),
			KPIs:   []KPI{kpi("Records", "1 942", "rec", "—")},
		},
		{
			ID: "naif", Name: "NAIF", Full: "Network AI Function (forward-looking)",
			Group: "AI (pre-standard)", Kind: "Deployment", Replicas: 2,
			SBIPath: "/nnaif-ai/v1", State: "UDSF (naif/*)", Status: "up",
			Desc:   "Forward-looking 6G intelligence: model registry + inference + MAPE-K control loop + MLOps. Pre-standard.",
			Specs:  []string{"TS 23.288 (anchors; pre-standard)"},
			Config: commonCM(2, "UDSF"),
			KPIs:   []KPI{kpi("Models (READY)", "3", "model", "—"), kpi("Control decisions", "48", "/5m", "—"), kpi("Drift checks", "6", "/5m", "—")},
		},
		// --- Substrate ---
		{
			ID: "postgres", Name: "Postgres", Full: "Relational substrate",
			Group: "Substrate", Kind: "StatefulSet + PVC", Replicas: 1,
			SBIPath: "TCP :5432", State: "PVC", Status: "up",
			Desc:   "Backs NRF profiles, UDR subscription data, and the SMF UE-IP ledger (mmt_nrf / mmt_udr / mmt_smf).",
			Specs:  []string{"—"},
			Config: []KV{cfg("MAX_CONNECTIONS", "200", true), cfg("SHARED_BUFFERS", "512MB", true)},
			KPIs:   []KPI{kpi("Connections", "38/200", "conn", "—"), kpi("TPS", "1 240", "txn/s", "—")},
		},
		{
			ID: "valkey", Name: "Valkey", Full: "In-memory substrate (UDSF backing)",
			Group: "Substrate", Kind: "StatefulSet + PVC", Replicas: 1,
			SBIPath: "RESP :6379", State: "PVC (AOF)", Status: "up",
			Desc:   "Backs the UDSF realm-scoped state store — all stateful NF sessions.",
			Specs:  []string{"—"},
			Config: []KV{cfg("MAXMEMORY", "4gb", true), cfg("APPENDONLY", "yes", true)},
			Alarms: []Alarm{al("valkey-1", "warning", "Single-instance UDSF", "Non-HA: a Valkey failure rolls active UE sessions — deploy Sentinel/Cluster for prod.", "2026-07-08T22:10:00Z")},
			KPIs:   []KPI{kpi("Keys", "31 204", "key", "—"), kpi("Memory", "1.9/4", "GiB", "—")},
		},
		{
			ID: "etcd", Name: "etcd", Full: "Coordination substrate",
			Group: "Substrate", Kind: "StatefulSet + PVC", Replicas: 1,
			SBIPath: "gRPC :2379", State: "PVC (RAFT)", Status: "up",
			Desc:   "Leader election + the AMF scheduler timer wheel (T3560/T3550).",
			Specs:  []string{"—"},
			Config: []KV{cfg("QUOTA_BACKEND_BYTES", "2147483648", true)},
			Alarms: []Alarm{al("etcd-1", "minor", "Single-node quorum", "No RAFT survivability — deploy a 3-node cluster for prod.", "2026-07-08T22:10:00Z")},
			KPIs:   []KPI{kpi("Keys", "412", "key", "—"), kpi("Leader changes", "0", "/1h", "—")},
		},
	}
	return b
}

// GroupOrder is the display order of the left-pane groups.
var GroupOrder = []string{
	"Access & Mobility", "Auth & Subscriber", "Session & User Plane",
	"Discovery & Slicing", "Charging & Exposure", "Location", "Messaging",
	"TSN / TSC", "Non-3GPP Access", "Analytics & Data Fabric",
	"AI (pre-standard)", "Substrate",
}
