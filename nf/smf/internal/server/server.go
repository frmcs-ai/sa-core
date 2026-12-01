// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the SMF's Nsmf_PDUSession handlers
// (TS 29.502 §5.2.2.2 Create, §5.2.2.3 Update, §5.2.2.4 Release)
// and the PDU session establishment orchestration of TS 23.502
// §4.3.2.2.1: SM policy from the PCF, UE IP from the IPAM ledger,
// N4 toward the UPF, N1/N2 back to the AMF.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/upfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
	// TS 29.502 V19.6.0 Table 6.1.3.2.3.1-3 assigns N1_SM_ERROR to
	// a 403 SmContextCreateError when the N1 SM message is rejected.
	causeN1SMError = "N1_SM_ERROR"

	// TS 24.501 V19.6.2 clause 7.3.1(c): an unassigned PTI in a
	// PDU SESSION ESTABLISHMENT REQUEST is answered with 5GSM STATUS
	// cause #81 "invalid PTI value". PTI zero is the unassigned value
	// (TS 24.007 procedure transaction identity coding).
	gsmCauseInvalidPTI = uint8(81)
)

// rollbackTimeout bounds the compensating calls that undo a partially
// established session. Short, because the UE has already failed and
// nothing is waiting on it -- but long enough for one SBI round trip
// plus an N4 DeleteSession, or the resource simply stays claimed.
var rollbackTimeout = config.OperatorDuration("SMF_ROLLBACK_TIMEOUT")

// indexWriteTimeout bounds the detached per-UPF index write. Generous
// because it is off the request path entirely; the only cost of it
// running long is a goroutine.
var indexWriteTimeout = config.OperatorDuration("SMF_INDEX_WRITE_TIMEOUT")

// UDSF realm/storage for SM contexts.
const (
	realm   = "smf"
	storage = "sm-contexts"
)

// StateClient is the narrow platform/state surface the SMF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// PCFClient is the SM-policy surface (internal/client.PCF).
type PCFClient interface {
	CreateSMPolicy(ctx context.Context, ctxData npcf.SmPolicyContextData) (string, *npcf.SmPolicyDecision, error)
	DeleteSMPolicy(ctx context.Context, smPolicyID string) error
	// UpdateSMPolicy reports SMF-side policy-control events to the PCF
	// (TS 29.512 §4.2.4) — here, the PCC-rule enforcement outcome
	// ("ruleReports") after the gNB answers a QoS-flow modification.
	UpdateSMPolicy(ctx context.Context, smPolicyID string, upd npcf.SmPolicyUpdateContextData) error
}

// AMFClient is the N1N2 transfer surface (internal/client.AMF).
type AMFClient interface {
	TransferN1N2(ctx context.Context, supi string, pduSessionID int, n1, n2 []byte, n2Type namf.NgapIeType, snssai *common.Snssai) error
}

// CHFClient is the Nchf_ConvergedCharging surface (internal/client.CHF).
// Optional — set via WithCharging; nil disables online charging.
type CHFClient interface {
	CreateCharging(ctx context.Context, supi string, pduSessionID int) (chargingRef string, err error)
	ReleaseCharging(ctx context.Context, chargingRef string, usedVolume int64) error
}

// UDMClient is the Nudm_SDM surface (internal/client.UDM). Optional —
// set via WithSubscription; nil skips the subscription-data fetch.
type UDMClient interface {
	GetSmData(ctx context.Context, supi string) ([]client.SmSubscription, error)
}

// NSACFClient is the Nnsacf_NSAC PDU-session admission surface
// (internal/client.NSACF). Optional — set via WithNSAC; nil skips
// PDU-session admission control.
type NSACFClient interface {
	UpdateNumOfPDUs(ctx context.Context, supi string, pduSessionID int, snssai common.Snssai, increase bool) (admitted bool, err error)
}

// IPAllocator is the UE IP ledger surface (internal/ipam.Allocator).
// Allocate's upf argument is the anchor key the claim is recorded
// under ("" = legacy single-anchor) — each fleet UPF has a DISJOINT
// carve-out and its own allocator, so the ledger keeps their index
// spaces independent (see migration 000002).
type IPAllocator interface {
	Allocate(ctx context.Context, dnn, upf, supi string, pduSessionID int) (netip.Addr, error)
	Release(ctx context.Context, dnn, supi string, pduSessionID int) error
}

// N4Client is the PFCP surface (internal/n4.Client).
type N4Client interface {
	EstablishSession(ctx context.Context, p n4.EstablishParams) (n4.EstablishResult, error)
	ActivateDownlink(ctx context.Context, upSEID uint64, gnbIP netip.Addr, gnbTEID uint32) error
	// DeactivateDownlink flips the DL FAR back to BUFF+NOCP and drops
	// the gNB tunnel (TS 23.502 §4.2.6 step 6, TS 29.244 §8.2.26).
	DeactivateDownlink(ctx context.Context, upSEID uint64) error
	// UpdateSessionAMBR sends N4 Session Modification with Update QER
	// (TS 29.244 §7.5.4.5) carrying the re-authorized Session-AMBR.
	UpdateSessionAMBR(ctx context.Context, upSEID uint64, qerID uint32, ambrULKbps, ambrDLKbps uint64) error
	// CreateQoSFlows / ReleaseQoSFlows install / remove dedicated QoS
	// flows: per-flow PDR pairs with SDF Filter + QFI and a per-flow
	// QER (TS 29.244 §7.5.4.2 Create-* in Modification, §7.5.4.6
	// Remove PDR, §7.5.4.9 Remove QER).
	CreateQoSFlows(ctx context.Context, upSEID uint64, dnn string, flows []n4.QoSFlowParams) error
	ReleaseQoSFlows(ctx context.Context, upSEID uint64, flows []n4.QoSFlowParams) error
	// ULCL insertion on the anchor UPF (TS 23.501 §5.6.4.2 via the
	// TS 29.244 §5.17.2 primitives — internal/n4/ulcl.go):
	// CreateULCLDownlink installs the DL PDR for traffic returning
	// from a local PSA (allocating the anchor's N9 endpoint),
	// CreateULCLUplink the SDF-filtered breakout PDR + FAR toward the
	// local PSA's N9 F-TEID, RemoveULCL tears one classifier down.
	CreateULCLDownlink(ctx context.Context, upSEID uint64, pdrID uint16, dnn string, n9TEID uint32, n9Addr netip.Addr) (uint32, netip.Addr, error)
	CreateULCLUplink(ctx context.Context, upSEID uint64, pdrID uint16, farID uint32, precedence uint32, dnn string, flowDescs []string, psaTEID uint32, psaAddr netip.Addr) error
	RemoveULCL(ctx context.Context, upSEID uint64, ulPDRID, dlPDRID uint16, farID uint32) error
	DeleteSession(ctx context.Context, upSEID uint64) error
}

// SMContext is the UDSF-persisted PDU session state. Everything a
// peer SMF replica needs to modify or release the session after this
// pod dies (the Phase-3 hinge pattern).
type SMContext struct {
	Ref          string         `json:"ref"`
	SUPI         string         `json:"supi"`
	PDUSessionID int            `json:"pduSessionId"`
	DNN          string         `json:"dnn"`
	SNSSAI       *common.Snssai `json:"sNssai,omitempty"`
	ServingNfId  string         `json:"servingNfId"`
	UEIPv4       string         `json:"ueIpv4"`
	CPSEID       uint64         `json:"cpSeid"`
	UPSEID       uint64         `json:"upSeid"`
	N3TEID       uint32         `json:"n3Teid"`
	N3Addr       string         `json:"n3Addr"`
	SMPolicyID   string         `json:"smPolicyId"`
	ChargingRef  string         `json:"chargingRef,omitempty"`
	// UpfID is the fleet anchor this session is established on (the
	// NRF NfInstanceId of the selected UPF; "" = the legacy static
	// anchor). Persisted so ANY replica routes every later N4
	// operation — modify, release, DL (de)activation, QoS flows,
	// recovery — to the same UPF's PFCP association (Phase 2).
	UpfID        string `json:"upfId,omitempty"`
	PTI          uint8  `json:"pti"`
	UpCnxState   string `json:"upCnxState"`
	AmbrUplink   string `json:"ambrUplink"`
	AmbrDownlink string `json:"ambrDownlink"`
	FiveQI       int    `json:"fiveQi"`
	ARPLevel     int    `json:"arpLevel"`
	// DefaultQFI is persisted because changing deployment config must not
	// silently change an existing flow's N1/N2/N4/N3 identity.
	DefaultQFI uint8 `json:"defaultQfi"`
	// QERID is the session-level QER installed at N4 establishment
	// for Session-AMBR enforcement (TS 29.244 §7.5.2.5); 0 when the
	// session was established without a QER. Persisted like the other
	// N4 resource IDs so a peer replica (or the association-recovery
	// path) can address the same QER with §7.5.4.5 Update QER.
	QERID uint32 `json:"qerId,omitempty"`
	// GnbAddr/GnbTEID is the gNB's downlink NG-U endpoint installed
	// on FAR 2 at activation (UpdateSmContext). Persisted so the
	// association-recovery path can re-activate the downlink after
	// re-creating the session on a restarted UPF.
	GnbAddr string `json:"gnbAddr,omitempty"`
	GnbTEID uint32 `json:"gnbTeid,omitempty"`
	// NSACIncremented records that an NSACF PDU-session INCREASE
	// succeeded for this session, so release (possibly on a peer
	// replica) knows to issue the matching DECREASE.
	NSACIncremented bool `json:"nsacIncremented,omitempty"`
	// Flows are the dedicated QoS flows bound from dynamic PCC rules
	// (TS 23.503 §6.1.3.2.4): the rule→flow map with QFIs and the N4
	// resource IDs. Lives in the UDSF record so peer replicas serve
	// UpdateNotify diffs / releases and the recovery sweep re-creates
	// the flows on a restarted UPF.
	Flows []QoSFlow `json:"flows,omitempty"`
	// Network-side 5GSM procedure supervision (TS 24.501 §6.3.2 /
	// §6.3.3). PendingProc marks the in-flight network-requested
	// procedure ("" | "MODIFY" | "RELEASE"), PendingN1 is the exact
	// N1 SM payload to retransmit on T3591/T3592 expiry, and
	// N1Retransmits counts performed retransmissions. All three live
	// in the UDSF record — not pod memory — so the replica that owns
	// a timer fire after failover still enforces the spec-bounded
	// "repeated four times" retransmission count.
	PendingProc   string `json:"pendingProc,omitempty"`
	PendingN1     []byte `json:"pendingN1,omitempty"`
	N1Retransmits int    `json:"n1Retransmits,omitempty"`
	// PendingN2 is the PDU Session Resource Modify Request Transfer
	// (TS 38.413 §9.3.4.3) paired with PendingN1 when the pending
	// modification changes dedicated QoS flows. It rides every
	// (re)transmission of the N1 command so NAS + N2 stay one unit,
	// and is cleared once the gNB answers (Modify Response) or the
	// procedure ends. PendingModQFIs are the QFIs sent in the QoS Flow
	// Add or Modify Request List — the correlation key for folding the
	// gNB's per-flow acceptance/failure (§9.3.4.4) back into Flows.
	// Both live in the UDSF record so a peer replica serves the
	// retransmissions and the Modify Response after failover.
	PendingN2      []byte  `json:"pendingN2,omitempty"`
	PendingModQFIs []uint8 `json:"pendingModQfis,omitempty"`
	// Secondary DN authentication (TS 23.502 §4.3.2.3, TS 33.501
	// §11.1 — secondaryauth.go). While PendingProc is SECONDARY-AUTH
	// (the PENDING-SECONDARY-AUTH state) the pending AUTHENTICATION
	// COMMAND lives in PendingN1/N1Retransmits above and
	// SecAuthSessionID correlates the EAP conversation on the DN-AAA
	// adapter — all in the UDSF record, so a replica taking over
	// mid-EAP resumes the procedure. EapResult is the DN's final
	// EAP-success, carried by the ESTABLISHMENT ACCEPT (TS 24.501
	// §6.3.1.1 a); DNAuthData is the DN's authorization data
	// (TS 33.501 §11.1.2 step 13), persisted for the session's life.
	SecAuthSessionID string            `json:"secAuthSessionId,omitempty"`
	EapResult        []byte            `json:"eapResult,omitempty"`
	DNAuthData       map[string]string `json:"dnAuthData,omitempty"`
	// ULCLs are the inserted Uplink Classifiers (TS 23.501 §5.6.4.2)
	// — one per PCC rule whose TrafficControlData routes to a
	// configured local DNAI. The full two-UPF topology (anchor-side
	// PDR/FAR IDs + both N9 F-TEIDs + the local PSA's session
	// identity) lives in the UDSF record so a peer replica tears it
	// down and the UPF-restart recovery sweeps (both the anchor's and
	// the local PSA's) restore it. Empty for single-anchor sessions —
	// the persisted record is byte-identical to the legacy shape.
	ULCLs   []ULCLBinding `json:"ulcls,omitempty"`
	Created time.Time     `json:"created"`
}

// Config carries the handler-level identity knobs.
type Config struct {
	// NfInstanceId is this SMF's NF instance UUID.
	NfInstanceId uuid.UUID
	// NotificationBase is this SMF's own base URL for callback URIs
	// handed to the PCF.
	NotificationBase string
	// N4Peer identifies the UPF this SMF anchors sessions on (its N4
	// endpoint) — the key of the per-UPF session index record the
	// association-recovery path enumerates. Empty falls back to a
	// single shared index (one-UPF deployments behave identically).
	N4Peer string
	// DefaultQFI is required operator configuration for the default QoS
	// flow; no protocol path supplies a fabricated fallback.
	DefaultQFI uint8
	// ReportPccRuleOutcome enables the SMF→PCF PCC-rule outcome report
	// (TS 29.512 §4.2.4 ruleReports) after the gNB answers a QoS-flow
	// modification: an admitted flow reports ruleStatus ACTIVE, a
	// refused/rolled-back flow INACTIVE + failureCode. Off by default —
	// when off the N2 Modify folding is byte-identical to legacy
	// (fire-and-forget); the report is best-effort and never affects the
	// session. Enabled via SMF_REPORT_PCC_RULE_OUTCOME.
	ReportPccRuleOutcome bool
}

// Handlers implements the Nsmf_PDUSession endpoints. Stateless: the
// SM context lives in UDSF, the IP ledger in Postgres, the UP state
// in the UPF.
type Handlers struct {
	cfg    Config
	st     StateClient
	ipam   IPAllocator
	n4c    N4Client
	pcf    PCFClient
	amf    AMFClient
	chf    CHFClient      // optional online charging (Nchf); nil = disabled
	udm    UDMClient      // optional Nudm_SDM subscription fetch; nil = disabled
	nsacf  NSACFClient    // optional Nnsacf_NSAC PDU admission; nil = disabled
	sched  TimerScheduler // optional persistent T3590/T3591/T3592 supervision; nil = disabled
	logger *slog.Logger
	// indexWrites tracks the detached per-UPF index writes so a caller
	// can wait for them. The index is best-effort and eventually
	// consistent by design, but "eventually" must still have a bound at
	// two moments: graceful shutdown, where an unflushed write loses
	// restart-restoration for that session, and tests, which would
	// otherwise race the goroutine and be fixed with a sleep.
	indexWrites sync.WaitGroup
	// pm carries the TS 28.552 session measurements. Nil until SetPM,
	// and every pm method is nil-safe, so an SMF without telemetry
	// degrades to no metrics rather than to a panic on the data path.
	pm *SessionPM

	// dldrOnce/dldrCh: the bounded network-triggered service-request
	// pipeline (see dldrEnqueue in upcnx.go). Started on the first
	// Downlink Data Report; lives for the process.
	dldrOnce sync.Once
	dldrCh   chan SMContext

	// dnaaa + secAuthDNNs enable DN-AAA secondary authentication
	// (TS 23.502 §4.3.2.3, secondaryauth.go) for the listed DNNs;
	// nil/empty = disabled (legacy establishments byte-identical).
	dnaaa       DNAAAClient
	secAuthDNNs map[string]bool

	// localPSAs enables ULCL insertion (TS 23.501 §5.6.4.2): the
	// DNAI → local-PSA map set via WithLocalPSAs (ulcl.go); nil/empty
	// = disabled (every session single-anchor, byte-identical).
	localPSAs map[string]LocalPSA

	// imsPCSCF maps an IMS/MCX DNN to its P-CSCF IPv4 addresses,
	// handed to the UE in the establishment ePCO for P-CSCF discovery
	// (TS 23.501 §5.16.3.10; set via WithIMSPCSCF, pco.go). A DNN
	// absent here gets no ePCO — establishments stay byte-identical.
	imsPCSCF map[string][]netip.Addr

	// fleet is the UPF pool (Phase 2 active-active anchors); nil =
	// legacy single static anchor (h.n4c / h.ipam used directly,
	// byte-identical behavior). With a fleet, establishment SELECTS
	// an anchor per session and every later N4 operation resolves the
	// session's stored UpfID through n4cFor/ipamFor.
	fleet *upfpool.Pool
}

// WithFleet enables UPF-fleet mode. Returns the receiver for chaining.
func (h *Handlers) WithFleet(p *upfpool.Pool) *Handlers {
	h.fleet = p
	return h
}

// n4cFor resolves exactly the anchor recorded in the SM context. Static and
// fleet modes are mutually exclusive; an unknown/empty fleet ID is a state
// error and must never redirect a live session to another UPF.
func (h *Handlers) n4cFor(upfID string) N4Client {
	c, err := h.resolveN4(upfID)
	if err != nil {
		return failingN4Client{err: err}
	}
	return c
}

func (h *Handlers) resolveN4(upfID string) (N4Client, error) {
	if h.fleet == nil {
		if upfID != "" {
			return nil, fmt.Errorf("smf: session records fleet UPF %q while fleet mode is disabled", upfID)
		}
		if h.n4c == nil {
			return nil, fmt.Errorf("smf: static N4 client is not configured")
		}
		return h.n4c, nil
	}
	if upfID == "" {
		return nil, fmt.Errorf("smf: fleet session has no recorded UPF instance ID")
	}
	u := h.fleet.Get(upfID)
	if u == nil {
		return nil, fmt.Errorf("smf: recorded UPF instance %q is not in the fleet", upfID)
	}
	c, ok := u.Client.(N4Client)
	if !ok || c == nil {
		return nil, fmt.Errorf("smf: recorded UPF instance %q has no N4 client", upfID)
	}
	return c, nil
}

// ipamFor applies the same exact-anchor rule to the UE-IP ledger.
func (h *Handlers) ipamFor(upfID string) IPAllocator {
	a, err := h.resolveIPAM(upfID)
	if err != nil {
		return failingIPAllocator{err: err}
	}
	return a
}

func (h *Handlers) resolveIPAM(upfID string) (IPAllocator, error) {
	if h.fleet == nil {
		if upfID != "" {
			return nil, fmt.Errorf("smf: session records fleet UPF %q while fleet mode is disabled", upfID)
		}
		if h.ipam == nil {
			return nil, fmt.Errorf("smf: static IP allocator is not configured")
		}
		return h.ipam, nil
	}
	if upfID == "" {
		return nil, fmt.Errorf("smf: fleet session has no recorded UPF instance ID")
	}
	u := h.fleet.Get(upfID)
	if u == nil {
		return nil, fmt.Errorf("smf: recorded UPF instance %q is not in the fleet", upfID)
	}
	a, ok := u.Alloc.(IPAllocator)
	if !ok || a == nil {
		return nil, fmt.Errorf("smf: recorded UPF instance %q has no IP allocator", upfID)
	}
	return a, nil
}

// The failing adapters preserve the existing operation-oriented interfaces
// while making an anchor-resolution failure observable at every call site.
// They never redirect the operation or mutate another UPF/IP ledger.
type failingN4Client struct{ err error }

func (f failingN4Client) EstablishSession(context.Context, n4.EstablishParams) (n4.EstablishResult, error) {
	return n4.EstablishResult{}, f.err
}
func (f failingN4Client) ActivateDownlink(context.Context, uint64, netip.Addr, uint32) error {
	return f.err
}
func (f failingN4Client) DeactivateDownlink(context.Context, uint64) error { return f.err }
func (f failingN4Client) UpdateSessionAMBR(context.Context, uint64, uint32, uint64, uint64) error {
	return f.err
}
func (f failingN4Client) CreateQoSFlows(context.Context, uint64, string, []n4.QoSFlowParams) error {
	return f.err
}
func (f failingN4Client) ReleaseQoSFlows(context.Context, uint64, []n4.QoSFlowParams) error {
	return f.err
}
func (f failingN4Client) CreateULCLDownlink(context.Context, uint64, uint16, string, uint32, netip.Addr) (uint32, netip.Addr, error) {
	return 0, netip.Addr{}, f.err
}
func (f failingN4Client) CreateULCLUplink(context.Context, uint64, uint16, uint32, uint32, string, []string, uint32, netip.Addr) error {
	return f.err
}
func (f failingN4Client) RemoveULCL(context.Context, uint64, uint16, uint16, uint32) error {
	return f.err
}
func (f failingN4Client) DeleteSession(context.Context, uint64) error { return f.err }

type failingIPAllocator struct{ err error }

func (f failingIPAllocator) Allocate(context.Context, string, string, string, int) (netip.Addr, error) {
	return netip.Addr{}, f.err
}
func (f failingIPAllocator) Release(context.Context, string, string, int) error { return f.err }

// selectAnchor picks the UPF for a new session: the fleet's
// DNN/S-NSSAI + priority + round-robin selection when fleet mode is
// on, else the legacy static anchor (upfID "").
func (h *Handlers) selectAnchor(dnn string, snssai *common.Snssai, tai string) (upfID string, n4c N4Client, alloc IPAllocator, err error) {
	if h.fleet == nil {
		// Legacy single-anchor: no fleet members exist, so the static
		// allocator's pool (SMF_UE_CIDR) is the only address space and
		// can't overlap anything.
		return "", h.n4c, h.ipam, nil
	}
	if h.fleet.Len() == 0 {
		// Fleet mode is ENABLED but no anchor has been discovered yet
		// (startup / all anchors aged out). Deliberately do NOT fall
		// back to the static allocator: it spans the whole SMF_UE_CIDR
		// (/16), which OVERLAPS the fleet carve-outs (/17 each) — a
		// session placed on it during the discovery window could later
		// collide with a fleet-allocated address. Reject instead; the
		// AMF/UE retries and discovery heals within a refresh tick.
		return "", nil, nil, fmt.Errorf("smf: UPF fleet enabled but no anchor available yet")
	}
	tok := ""
	if snssai != nil {
		// Sd is optional (*string) — an SD-less request selects by
		// SST alone.
		if snssai.Sd != nil && *snssai.Sd != "" {
			tok = fmt.Sprintf("%d-%s", snssai.Sst, *snssai.Sd)
		} else {
			tok = fmt.Sprintf("%d", snssai.Sst)
		}
	}
	// Locality is a PREFERENCE inside SelectAt, not a filter: a TAI
	// no UPF claims still gets a session from the DNN/slice-eligible
	// set. tai == "" (no ueLocation on the request) is exactly the
	// locality-blind behaviour that came before.
	u, serr := h.fleet.SelectAt(dnn, tok, tai)
	if serr != nil {
		return "", nil, nil, serr
	}
	h.logger.Info("smf: UPF anchor selected", "upf", u.Name, "upfId", u.ID, "dnn", dnn, "snssai", tok, "tai", tai)
	c, ok1 := u.Client.(N4Client)
	a, ok2 := u.Alloc.(IPAllocator)
	if !ok1 || !ok2 {
		return "", nil, nil, fmt.Errorf("upfpool: anchor %s mis-wired", u.ID)
	}
	return u.ID, c, a, nil
}

// WithIMSPCSCF configures the per-DNN P-CSCF IPv4 addresses the SMF
// advertises to the UE in the PDU SESSION ESTABLISHMENT ACCEPT ePCO
// (P-CSCF discovery, TS 23.501 §5.16.3.10). Returns the receiver for
// chaining; nil/empty leaves ePCO emission off.
func (h *Handlers) WithIMSPCSCF(pcscf map[string][]netip.Addr) *Handlers {
	h.imsPCSCF = pcscf
	return h
}

// WithCharging enables Nchf_ConvergedCharging online charging on the
// PDU-session lifecycle. Returns the receiver for chaining.
func (h *Handlers) WithCharging(chf CHFClient) *Handlers {
	h.chf = chf
	return h
}

// WithSubscription enables the Nudm_SDM Session Management
// subscription-data fetch at establishment. Returns the receiver for
// chaining.
func (h *Handlers) WithSubscription(udm UDMClient) *Handlers {
	h.udm = udm
	return h
}

// WithNSAC enables Nnsacf_NSAC PDU-session admission control on the
// PDU-session lifecycle. Returns the receiver for chaining.
func (h *Handlers) WithNSAC(nsacf NSACFClient) *Handlers {
	h.nsacf = nsacf
	return h
}

// New constructs a Handlers.
func New(cfg Config, st StateClient, alloc IPAllocator, n4c N4Client, pcf PCFClient, amf AMFClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{cfg: cfg, st: st, ipam: alloc, n4c: n4c, pcf: pcf, amf: amf, logger: logger}
}

// Router mounts the Nsmf_PDUSession paths; the app mounts it under
// /nsmf-pdusession/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/sm-contexts", h.PostSmContexts)
	r.Post("/sm-contexts/{smContextRef}/modify", h.UpdateSmContext)
	r.Post("/sm-contexts/{smContextRef}/release", h.ReleaseSmContext)
	return r
}

// smContextRef derives the deterministic SM context reference so a
// retried Create lands on the same context.
func smContextRef(supi string, psi int) string {
	return fmt.Sprintf("%s-%d", supi, psi)
}

// cpSEID derives a stable nonzero CP SEID from the context ref.
func cpSEID(ref string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(ref))
	s := h.Sum64()
	if s == 0 {
		s = 1
	}
	return s
}

// PostSmContexts implements Create SM Context (TS 29.502 §5.2.2.2).
// The multipart request carries SmContextCreateData plus the binary
// N1 SM message (PDU Session Establishment Request, TS 24.501
// §8.3.1) referenced by n1SmMsg.
func (h *Handlers) PostSmContexts(w http.ResponseWriter, r *http.Request) {
	// ONE observation point for fourteen exits. See pmWriter.
	var pmDone func()
	if h.pm != nil {
		w, pmDone = observe(h.pm.Establish, h.pm.Active, +1, w)
		defer pmDone()
	}
	rel, err := sbi.ParseRelated(r.Header.Get("Content-Type"), http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "parse body: "+err.Error())
		return
	}
	var create gen.SmContextCreateData
	if err := json.Unmarshal(rel.JSON, &create); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "SmContextCreateData decode: "+err.Error())
		return
	}
	if create.Supi == nil || *create.Supi == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "supi is mandatory in slice 1")
		return
	}
	if create.PduSessionId == nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "pduSessionId is mandatory")
		return
	}
	if create.Dnn == nil || *create.Dnn == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "dnn is mandatory")
		return
	}
	if create.N1SmMsg == nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "n1SmMsg is mandatory for establishment")
		return
	}
	n1Raw := rel.Binary[create.N1SmMsg.ContentId]
	if len(n1Raw) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"binary part "+create.N1SmMsg.ContentId+" missing")
		return
	}

	// Decode the 5GSM PDU Session Establishment Request (TS 24.501
	// §8.3.1) — PTI is echoed in the Accept.
	estReq, err := decodeEstablishmentRequest(n1Raw)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "N1 SM decode: "+err.Error())
		return
	}
	if estReq.PTI == 0 {
		// This check intentionally precedes subscription retrieval,
		// admission control, IP allocation, policy, N4 and persistence:
		// TS 24.501 clause 7.3.1(c) terminates the invalid transaction
		// with 5GSM STATUS; no PDU session procedure is started.
		status, err := (&nas.FivegsmStatus{
			PDUSessionID: estReq.PDUSessionID,
			PTI:          estReq.PTI,
			Cause5GSM:    nas.FiveGSMCause{Value: gsmCauseInvalidPTI},
		}).Encode()
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal,
				"encode 5GSM STATUS for invalid PTI: "+err.Error())
			return
		}
		h.writeCreateErrorN1(w, http.StatusForbidden, causeN1SMError,
			"unassigned PTI in PDU SESSION ESTABLISHMENT REQUEST", status)
		return
	}

	supi := string(*create.Supi)
	psi := int(*create.PduSessionId)
	dnn := string(*create.Dnn)
	ref := smContextRef(supi, psi)
	ctx := r.Context()

	// 0. Session Management subscription data (TS 23.502 §4.3.2.2.1
	//    step 4 — SMF retrieves SM subscription data via Nudm_SDM).
	//    A DNN absent from the subscribed DNN configurations rejects
	//    the establishment with DNN_NOT_SUPPORTED (TS 29.502
	//    §5.2.2.2); the subscribed session-AMBR / 5QI become the
	//    defaults the PCF decision overrides. Failure to obtain a
	//    configured subscription authority is not authorization.
	subDefaults := qosDefaults{ambrUL: "100 Mbps", ambrDL: "100 Mbps", fiveQI: 9, arpLevel: 8}
	if h.udm != nil {
		subs, err := h.udm.GetSmData(ctx, supi)
		switch {
		case err == nil:
			cfg, ok := dnnConfigFor(subs, create.SNssai, dnn)
			if !ok {
				h.writeProblem(w, http.StatusForbidden, "DNN_NOT_SUPPORTED",
					"dnn "+dnn+" not in the UE's session management subscription")
				return
			}
			subDefaults.apply(cfg)
			if mc := cfg.MissionCritical; mc != nil && (mc.Mps || len(mc.McServiceIds) > 0) {
				h.logger.Info("smf: mission-critical subscription applied (TS 23.501 §5.16.6 / TS 23.280 §8)",
					"supi", supi, "dnn", dnn, "mps", mc.Mps,
					"arpLevel", subDefaults.arpLevel, "mcServiceIds", mc.McServiceIds)
			}
		case errors.Is(err, client.ErrNoSmData):
			h.writeProblem(w, http.StatusForbidden, "SUBSCRIPTION_DENIED",
				"no session management subscription data for "+supi)
			return
		default:
			h.logger.Warn("smf: Nudm_SDM sm-data fetch failed; refusing establishment",
				"supi", supi, "err", err)
			h.writeProblem(w, http.StatusServiceUnavailable, causeInternal, "subscription authority unavailable")
			return
		}
	}

	// 0b. PDU-session admission control (TS 29.536 §5.2.2.3): the SMF
	//     reports an INCREASE to the NSACF; a slice at its PDU-session
	//     ceiling refuses the establishment (TS 29.502 §5.2.2.2
	//     REL_DUE_TO_SLICE_NOT_AUTHORIZED analogue — we use 403
	//     INSUFFICIENT_RESOURCES_SLICE). Transport failure refuses
	//     establishment; we remember whether the INCREASE
	//     succeeded so a later teardown only DECREASEs a real count.
	nsacIncremented := false
	if h.nsacf != nil && create.SNssai != nil {
		admitted, nsacErr := h.nsacf.UpdateNumOfPDUs(ctx, supi, psi, *create.SNssai, true)
		switch {
		case nsacErr != nil:
			h.logger.Warn("smf: NSACF NumOfPDUsUpdate failed; refusing establishment",
				"supi", supi, "psi", psi, "err", nsacErr)
			h.writeProblem(w, http.StatusServiceUnavailable, causeInternal, "slice admission authority unavailable")
			return
		case !admitted:
			h.writeProblem(w, http.StatusForbidden, "INSUFFICIENT_RESOURCES_SLICE",
				"NSACF rejected the PDU session (slice at maximum)")
			return
		default:
			nsacIncremented = true
		}
	}

	// COMPENSATION MUST NOT RIDE THE REQUEST CONTEXT.
	//
	// Every rollback below undoes a resource this handler has already
	// claimed: a UE IP address, an NSAC admission slot, a PCF policy, an
	// N4 session on the UPF. They ran on ctx = r.Context(), which is
	// cancelled the moment the caller gives up -- and the caller giving
	// up is PRECISELY when rollback is needed. A cancelled context makes
	// each cleanup call fail instantly, so the claim is never released.
	//
	// Measured: at 500 PDU establishments/s the AMF's ~5s client timeout
	// fired on 43% of them, and the SMF was left holding 65,919 IP
	// addresses against 25,811 active sessions -- 40,108 leaked, one per
	// timed-out establishment. Every subsequent run started from a
	// smaller pool, so success degraded run over run and looked like a
	// worsening core rather than a leak.
	//
	// The compensation therefore gets its own context: detached from the
	// caller's cancellation, with a deadline of its own. The UE is
	// already failed either way; the only question is whether the
	// network keeps the resources it allocated for them.
	// PER-LEG TIMING. Establishment ran 710ms at p50 and 3,545ms at p90
	// against a 250ms SLO while the legs we could measure summed to
	// ~260ms. The aggregate cannot say WHICH leg, and a per-NF SLO says
	// how long that NF took -- not how long this handler waited to reach
	// it. The gap between those two is where the missing time is.
	var legs *EstablishLegs
	if h.pm != nil {
		legs = h.pm.Legs
	}
	tTotal := time.Now()
	defer func() { legAt(legs, legTotal, tTotal) }()

	rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer rbCancel()

	// nsacRollback issues the compensating DECREASE when a later
	// establishment step fails after the INCREASE was admitted.
	nsacRollback := func() {
		if nsacIncremented && h.nsacf != nil && create.SNssai != nil {
			_, _ = h.nsacf.UpdateNumOfPDUs(rbCtx, supi, psi, *create.SNssai, false)
		}
	}

	// 0. Anchor selection (Phase 2 UPF fleet): pick the UPF that
	//    serves this DNN/S-NSSAI (priority + round-robin among
	//    equals); legacy deployments resolve to the static anchor
	//    with upfID "".
	tAnchor := time.Now()
	upfID, n4sel, allocSel, err := h.selectAnchor(dnn, create.SNssai, taiFromUELocation(create.UeLocation))
	legAt(legs, legAnchor, tAnchor)
	if err != nil {
		nsacRollback()
		h.writeProblem(w, http.StatusServiceUnavailable, causeInternal, "upf selection: "+err.Error())
		return
	}

	// 1. UE IP address (TS 23.501 §5.8.2.2) — from the SELECTED
	//    anchor's carve-out, recorded under its upf key.
	tIPAM := time.Now()
	ueIP, err := allocSel.Allocate(ctx, dnn, upfID, supi, psi)
	legAt(legs, legIPAM, tIPAM)
	if err != nil {
		nsacRollback()
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "ip allocation: "+err.Error())
		return
	}

	// 2. SM Policy Association (TS 23.502 §4.3.2.2.1 step 9 /
	//    TS 29.512 §4.2.2.2).
	polCtx := npcf.SmPolicyContextData{
		Supi:            common.Supi(supi),
		PduSessionId:    common.PduSessionId(psi),
		PduSessionType:  common.IPV4,
		Dnn:             dnn,
		NotificationUri: common.Uri(h.cfg.NotificationBase + "/callbacks/sm-policy/" + ref),
	}
	if create.SNssai != nil {
		polCtx.SliceInfo = create.SNssai
	}
	ip4 := common.Ipv4Addr(ueIP.String())
	polCtx.Ipv4Address = &ip4
	tPolicy := time.Now()
	smPolicyID, decision, err := h.pcf.CreateSMPolicy(ctx, polCtx)
	legAt(legs, legPolicy, tPolicy)
	if err != nil {
		nsacRollback()
		_ = allocSel.Release(rbCtx, dnn, supi, psi)
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "sm policy: "+err.Error())
		return
	}
	ambrUL, ambrDL, fiveQI, arpLevel := decisionQoS(decision, subDefaults)

	// Establishment-time dynamic PCC rules: the initial decision may
	// already carry pccRules/qosDecs (static YAML rules or a
	// pre-existing AF app session). The same binding code path as
	// UpdateNotify (TS 23.503 §6.1.3.2.4) allocates QFIs here; the
	// flows ride the N4 establishment and the ESTABLISHMENT ACCEPT.
	flows, err := flowsFromDecision(decision, nil)
	if err != nil {
		h.logger.Warn("smf: establishment-time PCC rule binding failed; continuing with default flow only",
			"ref", ref, "err", err)
		flows = nil
	}
	n4Flows := make([]n4.QoSFlowParams, 0, len(flows))
	for _, f := range flows {
		n4Flows = append(n4Flows, n4FlowParams(f))
	}

	// 3. N4 session on the UPF (TS 23.502 §4.3.2.2.1 step 10 /
	//    TS 29.244 §7.5.2). The authorized Session-AMBR rides along as
	//    a session-level QER (§7.5.2.5) referenced by both PDRs.
	seid := cpSEID(ref)
	tN4 := time.Now()
	estRes, err := n4sel.EstablishSession(ctx, n4.EstablishParams{
		CPSEID:       seid,
		SUPI:         supi,
		PDUSessionID: psi,
		UEIP:         ueIP,
		DNN:          dnn,
		DefaultQFI:   h.cfg.DefaultQFI,
		AmbrULKbps:   kbpsFromBitRate(ambrUL),
		AmbrDLKbps:   kbpsFromBitRate(ambrDL),
		Flows:        n4Flows,
	})
	legAt(legs, legN4, tN4)
	if err != nil {
		nsacRollback()
		_ = h.pcf.DeleteSMPolicy(rbCtx, smPolicyID)
		_ = allocSel.Release(rbCtx, dnn, supi, psi)
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "n4 establishment: "+err.Error())
		return
	}

	// 4. Persist the SM context — the failover contract. UpfID pins
	//    every later N4 operation to the selected anchor.
	smCtx := SMContext{
		Ref:             ref,
		SUPI:            supi,
		PDUSessionID:    psi,
		DNN:             dnn,
		SNSSAI:          create.SNssai,
		UpfID:           upfID,
		UEIPv4:          ueIP.String(),
		CPSEID:          seid,
		UPSEID:          estRes.UPSEID,
		N3TEID:          estRes.N3TEID,
		N3Addr:          estRes.N3Addr.String(),
		SMPolicyID:      smPolicyID,
		PTI:             estReq.PTI,
		UpCnxState:      "ACTIVATING",
		AmbrUplink:      ambrUL,
		AmbrDownlink:    ambrDL,
		FiveQI:          fiveQI,
		ARPLevel:        arpLevel,
		DefaultQFI:      h.cfg.DefaultQFI,
		QERID:           estRes.QERID,
		NSACIncremented: nsacIncremented,
		Flows:           flows,
		Created:         time.Now().UTC(),
	}
	smCtx.ServingNfId = uuid.UUID(create.ServingNfId).String()

	// Establishment-time ULCL insertion (TS 23.501 §5.6.4.2: "The SMF
	// may decide to insert in the data path of a PDU Session an 'UL
	// CL'" — here when the initial decision already carries a PCC rule
	// whose TrafficControlData routes to a configured local DNAI).
	// Best-effort like the dedicated flows: a failed insertion never
	// fails the establishment. Invisible to the UE — nothing changes
	// on the N1 ACCEPT.
	h.applyULCL(ctx, &smCtx, decision)

	// Open an Nchf_ConvergedCharging session for the PDU session
	// (TS 32.255 — the SMF is the charging trigger). Best-effort in this
	// slice: a charging failure is logged, not fatal to the session.
	if h.chf != nil {
		tCharging := time.Now()
		cref, cerr := h.chf.CreateCharging(ctx, supi, psi)
		legAt(legs, legCharging, tCharging)
		if cerr != nil {
			h.logger.Warn("smf: charging create failed (continuing)", "supi", supi, "err", cerr)
		} else {
			smCtx.ChargingRef = cref
		}
	}

	// 4b. Secondary DN authentication (TS 23.502 §4.3.2.3 /
	//     TS 33.501 §11.1.2): for a DNN configured with
	//     secondaryAuth required, open the EAP conversation with the
	//     DN-AAA — notified with GPSI + the allocated UE IP (step 8)
	//     — and stage the first PDU SESSION AUTHENTICATION COMMAND
	//     on the context instead of the ACCEPT. The ACCEPT is
	//     withheld until the DN concludes (secondaryauth.go). An
	//     unreachable DN-AAA fails the establishment: the DNN
	//     REQUIRES the authentication, so admitting without it would
	//     be a policy bypass.
	if h.secondaryAuthRequired(dnn) {
		gpsi := ""
		if create.Gpsi != nil {
			gpsi = string(*create.Gpsi)
		}
		if _, err := h.beginSecondaryAuth(ctx, &smCtx, gpsi); err != nil {
			nsacRollback()
			_ = h.n4cFor(smCtx.UpfID).DeleteSession(rbCtx, estRes.UPSEID)
			_ = h.pcf.DeleteSMPolicy(rbCtx, smPolicyID)
			_ = h.ipamFor(smCtx.UpfID).Release(rbCtx, dnn, supi, psi)
			h.writeProblem(w, http.StatusForbidden, "DNN_DENIED",
				"secondary authentication could not start: "+err.Error())
			return
		}
	}

	// CP-SEID -> ref record, SYNCHRONOUS, MANDATORY, and BEFORE the
	// SM-context persist — deliberately unlike the index write below.
	// It is the Downlink Data Report consumer's ONLY resolution (there
	// is no fallback: the 1M rung proved every silent fallback on this
	// path is where paging goes to die — the partial index read and the
	// detached write's 1.6% loss each killed it independently). A
	// session this record cannot be written for must not exist, so a
	// failed PUT fails the establishment with the same rollback as any
	// other step. One ~60-byte PUT, no read-modify-write contention:
	// ~1ms against a ~19ms establishment.
	if err := h.seidRecordPut(ctx, seid, ref); err != nil {
		nsacRollback()
		_ = h.n4cFor(smCtx.UpfID).DeleteSession(rbCtx, estRes.UPSEID)
		_ = h.pcf.DeleteSMPolicy(rbCtx, smPolicyID)
		_ = h.ipamFor(smCtx.UpfID).Release(rbCtx, dnn, supi, psi)
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist n4 seid record: "+err.Error())
		return
	}
	tPersist := time.Now()
	errPersist := h.persist(ctx, &smCtx)
	legAt(legs, legPersist, tPersist)
	if errPersist != nil {
		nsacRollback()
		h.seidRecordDelete(rbCtx, seid)
		_ = h.n4cFor(smCtx.UpfID).DeleteSession(rbCtx, estRes.UPSEID)
		_ = h.pcf.DeleteSMPolicy(rbCtx, smPolicyID)
		_ = h.ipamFor(smCtx.UpfID).Release(rbCtx, dnn, supi, psi)
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+errPersist.Error())
		return
	}

	// Per-UPF session index — the recovery path's enumeration key
	// (the UDSF has no list operation; same pattern as the PCF's
	// sm-policy binding index). Best-effort: a failed index write
	// degrades UPF-restart restoration for this session only.
	// OFF THE CRITICAL PATH.
	//
	// The doc comment on indexAdd already said what this is:
	// "Best-effort: failures are logged, not surfaced -- the session
	// itself is already durable; only its restart-restoration is
	// degraded." A step whose failure is acceptable has no business
	// deciding how long the UE waits for its Accept.
	//
	// It was the single largest cost in establishment. At 600/s on the
	// 1M rung it measured 1,439.9 ms of a 2,322.5 ms total -- 62% --
	// because a per-UPF index was one record read-modify-written per
	// session. Sharding (recovery.go) fixes the write amplification;
	// this makes the remaining cost invisible to the UE.
	//
	// context.WithoutCancel: the request context is cancelled the
	// moment the handler returns, and an index write that dies with it
	// would leave exactly the gap this index exists to close. Same
	// reasoning as the compensation path above.
	h.indexWrites.Add(1)
	go func(ref string) {
		defer h.indexWrites.Done()
		ictx, icancel := context.WithTimeout(context.WithoutCancel(ctx), indexWriteTimeout)
		defer icancel()
		tIndex := time.Now()
		h.indexAdd(ictx, ref)
		legAt(legs, legIndex, tIndex)
	}(ref)

	h.logger.Info("smf: SM context created",
		"ref", ref, "dnn", dnn, "ueIp", smCtx.UEIPv4,
		"upSeid", smCtx.UPSEID, "n3Teid", smCtx.N3TEID)

	// 5. Respond 201, then push N1 Accept + N2 Setup Request to the
	//    AMF via Namf_Communication (TS 23.502 §4.3.2.2.1 step 11 —
	//    a separate service operation, not part of this response).
	psiOut := common.PduSessionId(psi)
	created := gen.SmContextCreatedData{
		PduSessionId: &psiOut,
		SNssai:       create.SNssai,
	}
	up := gen.ACTIVATING
	created.UpCnxState = &up
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", apiRoot(r)+"/nsmf-pdusession/v1/sm-contexts/"+ref)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(created)

	// PENDING-SECONDARY-AUTH: the first downlink N1 is the PDU
	// SESSION AUTHENTICATION COMMAND under T3590 (TS 24.501
	// §6.3.1.2.1 "send the ... COMMAND ... and ... start timer
	// T3590"), not the ACCEPT. Arm-before-send is safe: a fire
	// racing the send just retransmits. The UE is CM-CONNECTED for
	// the whole establishment, so no paging is involved in the
	// delivery.
	if smCtx.PendingProc == pendingSecondaryAuth {
		if err := h.armN1Timer(ctx, ref, pendingSecondaryAuth); err != nil {
			h.logger.Error("smf: arm T3590", "ref", ref, "err", err)
		}
		go h.pushAuthenticationCommand(smCtx)
		return
	}

	go h.pushN1N2(smCtx)
}

// pushN1N2 builds and transfers the PDU Session Establishment Accept
// (N1) and PDU Session Resource Setup Request Transfer (N2) to the
// AMF. Runs after the 201 so the AMF has the SM context ref before
// the transfer arrives.
func (h *Handlers) pushN1N2(smCtx SMContext) {
	ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("SMF_INTERNAL_OPERATION_TIMEOUT"))
	defer cancel()

	ueIP, err := netip.ParseAddr(smCtx.UEIPv4)
	if err != nil {
		h.logger.Error("smf: bad stored UE IP", "ref", smCtx.Ref, "err", err)
		return
	}
	n1, err := buildEstablishmentAccept(uint8(smCtx.PDUSessionID), smCtx.PTI, ueIP,
		smCtx.AmbrUplink, smCtx.AmbrDownlink, smCtx.DNN, smCtx.SNSSAI, smCtx.Flows, smCtx.EapResult,
		h.imsPCSCF[smCtx.DNN], smCtx.DefaultQFI)
	if err != nil {
		h.logger.Error("smf: build N1 accept", "ref", smCtx.Ref, "err", err)
		return
	}
	n3Addr, err := netip.ParseAddr(smCtx.N3Addr)
	if err != nil {
		h.logger.Error("smf: bad stored N3 addr", "ref", smCtx.Ref, "err", err)
		return
	}
	ulBps, dlBps := bpsFromBitRate(smCtx.AmbrUplink), bpsFromBitRate(smCtx.AmbrDownlink)
	n2, err := buildSetupRequestTransfer(ulBps, dlBps, n3Addr, smCtx.N3TEID,
		smCtx.FiveQI, smCtx.ARPLevel, int(smCtx.DefaultQFI))
	if err != nil {
		h.logger.Error("smf: build N2 setup transfer", "ref", smCtx.Ref, "err", err)
		return
	}
	if err := h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID, n1, n2, namf.PDURESSETUPREQ, smCtx.SNSSAI); err != nil {
		h.logger.Error("smf: N1N2 transfer", "ref", smCtx.Ref, "err", err)
		return
	}
	h.logger.Info("smf: N1N2 transfer initiated", "ref", smCtx.Ref)
}

// UpdateSmContext implements Update SM Context (TS 29.502 §5.2.2.3):
//
//   - n1SmMsg — an uplink 5GSM answer closing a network-requested
//     procedure (T3591/T3592 supervision, see handleUplinkN1);
//   - bare upCnxState — the connection-management legs (upcnx.go);
//   - n2SmInfoType=PDU_RES_SETUP_RSP — establishment / re-activation
//     closure: install the gNB's DL tunnel, flip to ACTIVATED;
//   - n2SmInfoType=PDU_RES_MOD_RSP / PDU_RES_MOD_FAIL — the gNB's
//     answer to a PDU Session Resource Modify (n2modify.go).
func (h *Handlers) UpdateSmContext(w http.ResponseWriter, r *http.Request) {
	ref := chi.URLParam(r, "smContextRef")
	rel, err := sbi.ParseRelated(r.Header.Get("Content-Type"), http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "parse body: "+err.Error())
		return
	}
	var upd gen.SmContextUpdateData
	if err := json.Unmarshal(rel.JSON, &upd); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "SmContextUpdateData decode: "+err.Error())
		return
	}

	ctx := r.Context()
	smCtx, err := h.load(ctx, ref)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown smContextRef "+ref)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "load sm context: "+err.Error())
		return
	}

	// Uplink N1 SM message forwarded by the AMF — the UE's answer to
	// a network-requested procedure (TS 24.501 §6.3.2 / §6.3.3). This
	// is where the T3591 / T3592 supervision loops close.
	if upd.N1SmMsg != nil {
		n1Raw := rel.Binary[upd.N1SmMsg.ContentId]
		if len(n1Raw) == 0 {
			h.writeProblem(w, http.StatusBadRequest, causeBadParam,
				"binary part "+upd.N1SmMsg.ContentId+" missing")
			return
		}
		h.handleUplinkN1(ctx, w, ref, smCtx, n1Raw)
		return
	}

	// Bare user-plane connection-state changes (TS 29.502 §5.2.2.3
	// upCnxState) — the connection-management procedures.
	if upd.N2SmInfo == nil && upd.UpCnxState != nil {
		switch *upd.UpCnxState {
		case gen.DEACTIVATED:
			h.deactivateUserPlane(ctx, w, ref, smCtx)
		case gen.ACTIVATING:
			h.reactivateUserPlane(ctx, w, ref, smCtx)
		default:
			h.writeProblem(w, http.StatusBadRequest, causeBadParam,
				"unsupported upCnxState "+string(*upd.UpCnxState))
		}
		return
	}

	if upd.N2SmInfo == nil || upd.N2SmInfoType == nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"n2SmInfo + n2SmInfoType required")
		return
	}
	n2Raw := rel.Binary[upd.N2SmInfo.ContentId]
	if len(n2Raw) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"binary part "+upd.N2SmInfo.ContentId+" missing")
		return
	}
	switch *upd.N2SmInfoType {
	case gen.PDURESSETUPRSP:
		// fall through to the setup-response leg below
	case n2SmInfoTypePDUResModRsp:
		h.handleN2ModifyResponse(ctx, w, ref, smCtx, n2Raw)
		return
	case n2SmInfoTypePDUResModFail:
		h.handleN2ModifyFailure(ctx, w, ref, smCtx, n2Raw)
		return
	default:
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"unsupported n2SmInfoType "+string(*upd.N2SmInfoType))
		return
	}
	gnbAddr, gnbTEID, err := parseSetupResponseTransfer(n2Raw)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}

	// Install the downlink leg (TS 29.244 §7.5.4).
	if err := h.n4cFor(smCtx.UpfID).ActivateDownlink(ctx, smCtx.UPSEID, gnbAddr, gnbTEID); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "n4 modification: "+err.Error())
		return
	}
	smCtx.UpCnxState = "ACTIVATED"
	// Persist the gNB tunnel so association recovery can re-activate
	// the downlink after re-creating the session on a restarted UPF.
	smCtx.GnbAddr, smCtx.GnbTEID = gnbAddr.String(), gnbTEID
	if err := h.persist(ctx, smCtx); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
		return
	}

	h.logger.Info("smf: SM context activated",
		"ref", ref, "gnb", gnbAddr.String(), "gnbTeid", gnbTEID)

	up := gen.ACTIVATED
	out := gen.SmContextUpdatedData{UpCnxState: &up}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}

// ReleaseSmContext implements Release SM Context (TS 29.502
// §5.2.2.4): N4 teardown, SM policy termination, IP release and SM
// context deletion. Section 5.2.2.4.1 expressly requires the SMF to
// release this context "without sending any signalling towards the
// 5G-AN and the UE". TS 23.502 §4.3.4.2 steps 1c/3c likewise reserve
// this operation for cases where no N1/N2 SM signalling is needed.
// Therefore this handler must neither send PDU SESSION RELEASE COMMAND
// nor arm T3592; those belong to the distinct network-requested release
// procedure carried through Update SM Context / Namf communication.
func (h *Handlers) ReleaseSmContext(w http.ResponseWriter, r *http.Request) {
	var pmDone func()
	if h.pm != nil {
		w, pmDone = observe(h.pm.Release, h.pm.Active, -1, w)
		defer pmDone()
	}
	ref := chi.URLParam(r, "smContextRef")
	// Body (SmContextReleaseData) is optional; drain and ignore in
	// slice 1 — the cause doesn't change the teardown.
	_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 1<<20))

	ctx := r.Context()
	smCtx, err := h.load(ctx, ref)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown smContextRef "+ref)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "load sm context: "+err.Error())
		return
	}

	// Complete teardown even if the NF service consumer gives up waiting.
	// Riding its request context would allow N4 to be gone while policy,
	// IP, NSAC or the authoritative SM context remain allocated.
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()

	// A RELEASE marker can only have been persisted after the old
	// network-requested path already completed N4/policy/IP/NSAC teardown.
	// A spec-correct Release SM Context retry completes that interrupted
	// operation by cancelling T3592 and deleting only the residual record;
	// repeating the resource teardown would double-decrement accounting.
	if smCtx.PendingProc == pendingRelease {
		h.cancelN1Timer(rbCtx, ref, TimerT3592)
		if err := h.deleteSMContext(rbCtx, ref); err != nil && !errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete sm context: "+err.Error())
			return
		}
		h.logger.Info("smf: residual releasing SM context released without N1/N2 signalling", "ref", ref)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Release SM Context does not enter the UE-requested NAS procedure,
	// but it still terminates any supervised procedure whose owning SM
	// context is being deleted. Stop T3590/T3591 so no stale timer can
	// retransmit signalling after this operation returns.
	if smCtx.PendingProc == pendingSecondaryAuth {
		h.cancelN1Timer(rbCtx, ref, TimerT3590)
		smCtx.PendingProc, smCtx.PendingN1, smCtx.N1Retransmits = "", nil, 0
		smCtx.SecAuthSessionID = ""
	} else if smCtx.PendingProc == pendingModify {
		// Release SM Context supersedes a network-requested modification;
		// stop T3591 before deleting its durable procedure state.
		h.cancelN1Timer(rbCtx, ref, TimerT3591)
	}

	h.releaseSessionResourcesWithContext(rbCtx, smCtx)

	if err := h.deleteSMContext(rbCtx, ref); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete sm context: "+err.Error())
		return
	}

	h.logger.Info("smf: SM context released without N1/N2 signalling", "ref", ref)
	w.WriteHeader(http.StatusNoContent)
}

// --- persistence ---

func (h *Handlers) persist(ctx context.Context, smCtx *SMContext) error {
	raw, err := json.Marshal(smCtx)
	if err != nil {
		return err
	}
	return h.st.PutRecord(ctx, realm, storage, smCtx.Ref, state.Record{
		Body:        raw,
		ContentType: "application/json",
	})
}

func (h *Handlers) load(ctx context.Context, ref string) (*SMContext, error) {
	rec, err := h.st.GetRecord(ctx, realm, storage, ref)
	if err != nil {
		return nil, err
	}
	var smCtx SMContext
	if err := json.Unmarshal(rec.Body, &smCtx); err != nil {
		return nil, fmt.Errorf("decode stored sm context: %w", err)
	}
	return &smCtx, nil
}

// --- helpers ---

// establishmentRequest carries the 5GSM header fields plus the
// decoded body of a PDU Session Establishment Request.
type establishmentRequest struct {
	PDUSessionID uint8
	PTI          uint8
	Body         nas.PDUSessionEstablishmentRequest
}

// decodeEstablishmentRequest parses the 5GSM header (TS 24.501
// §9.1.1: EPD, PDU session id, PTI, message type) and decodes the
// PDU Session Establishment Request body (§8.3.1). The generated
// Decode expects the 4-byte header already stripped, matching how
// gennas.DecodeNASMessage hands off 5GMM payloads.
func decodeEstablishmentRequest(raw []byte) (*establishmentRequest, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("nas: 5GSM message too short (%d bytes)", len(raw))
	}
	if raw[0] != 0x2E { // EPD — 5G session management (TS 24.007)
		return nil, fmt.Errorf("nas: not a 5GSM message (EPD %#x)", raw[0])
	}
	if raw[3] != nas.MessageTypePDUSessionEstablishmentRequest {
		return nil, fmt.Errorf("nas: message type %#x is not Establishment Request", raw[3])
	}
	out := &establishmentRequest{PDUSessionID: raw[1], PTI: raw[2]}
	if err := out.Body.Decode(raw[4:]); err != nil {
		return nil, err
	}
	return out, nil
}

// qosDefaults are the pre-policy session QoS values: 3GPP-sane
// constants, overridden by the UE's subscribed DNN configuration
// (Nudm_SDM sm-data) when the UDM is wired. The PCF decision has the
// final word (decisionQoS).
type qosDefaults struct {
	ambrUL, ambrDL   string
	fiveQI, arpLevel int
}

// apply folds a subscribed DnnConfiguration into the defaults.
func (q *qosDefaults) apply(cfg client.DnnConfig) {
	if cfg.SessionAmbr != nil {
		if cfg.SessionAmbr.Uplink != "" {
			q.ambrUL = cfg.SessionAmbr.Uplink
		}
		if cfg.SessionAmbr.Downlink != "" {
			q.ambrDL = cfg.SessionAmbr.Downlink
		}
	}
	if cfg.FiveGQosProfile != nil {
		if cfg.FiveGQosProfile.FiveQi != 0 {
			q.fiveQI = cfg.FiveGQosProfile.FiveQi
		}
		if cfg.FiveGQosProfile.PriorityLevel != 0 {
			q.arpLevel = cfg.FiveGQosProfile.PriorityLevel
		}
	}
	// Multimedia Priority Service (TS 23.501 §5.16.6): an MPS-subscribed
	// UE's session gets prioritized ARP so its default flow survives
	// congestion. Only elevates — a stronger (numerically lower) level
	// already set by the subscribed 5G QoS profile is kept (§5.7.2.2:
	// 1 = highest).
	if cfg.MissionCritical != nil && cfg.MissionCritical.Mps && mpsARPLevel < q.arpLevel {
		q.arpLevel = mpsARPLevel
	}
}

// mpsARPLevel is the ARP priority level an MPS subscription confers
// (TS 23.501 §5.16.6 / §5.7.2.2): within the operator-authorized 1–8
// priority band, above ordinary traffic (default level 8) yet below
// the MC breakout flows the PCF derives (ARP 1–2).
const mpsARPLevel = 5

// snssaiEqual reports S-NSSAI identity per TS 23.003 V19.6.0 §28.4.2 and
// TS 29.571 V19.6.0 §5.4.4.2: equal SST, and SD either both-absent or both
// the same value (case-insensitive). Per TS 29.571 §5.4.4.2 sd "shall be
// absent if no SD value is associated with the SST", so an absent SD and a
// present SD are DISTINCT S-NSSAIs — this comparison has no SST-only
// wildcard.
func snssaiEqual(a, b *common.Snssai) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Sst != b.Sst {
		return false
	}
	as, bs := "", ""
	if a.Sd != nil {
		as = strings.ToLower(strings.TrimSpace(*a.Sd))
	}
	if b.Sd != nil {
		bs = strings.ToLower(strings.TrimSpace(*b.Sd))
	}
	return as == bs
}

// dnnConfigFor finds the DnnConfiguration for (S-NSSAI, DNN) in the
// subscribed sm-data. A nil request matches any entry (a UE that does not
// signal an S-NSSAI — slice 1 UEs don't always signal one). When the
// request DOES carry a slice, the subscription entry must be the SAME
// S-NSSAI: an absent SD and a present SD are distinct slices, so there is
// no "SST-only matches any SD" fallback (TS 23.003 §28.4.2).
func dnnConfigFor(subs []client.SmSubscription, requested *common.Snssai, dnn string) (client.DnnConfig, bool) {
	for _, sub := range subs {
		if requested != nil && sub.SingleNssai != nil && !snssaiEqual(sub.SingleNssai, requested) {
			continue
		}
		if cfg, ok := sub.DnnConfigurations[dnn]; ok {
			return cfg, true
		}
	}
	return client.DnnConfig{}, false
}

// decisionQoS extracts the session rule's AMBR + default QoS from
// the PCF decision (TS 29.512 §5.6.2.7), falling back to the
// subscribed / constant defaults.
func decisionQoS(d *npcf.SmPolicyDecision, def qosDefaults) (ambrUL, ambrDL string, fiveQI, arpLevel int) {
	ambrUL, ambrDL = def.ambrUL, def.ambrDL
	fiveQI, arpLevel = def.fiveQI, def.arpLevel
	if d == nil || d.SessRules == nil {
		return
	}
	for _, rule := range *d.SessRules {
		if rule.AuthSessAmbr != nil {
			ambrUL = string(rule.AuthSessAmbr.Uplink)
			ambrDL = string(rule.AuthSessAmbr.Downlink)
		}
		if rule.AuthDefQos != nil {
			if rule.AuthDefQos.N5qi != nil {
				fiveQI = int(*rule.AuthDefQos.N5qi)
			}
			if rule.AuthDefQos.Arp != nil && rule.AuthDefQos.Arp.PriorityLevel != nil {
				arpLevel = int(*rule.AuthDefQos.Arp.PriorityLevel)
			}
		}
		break
	}
	return
}

// kbpsFromBitRate converts a TS 29.571 BitRate to kilobits/second —
// the unit of the PFCP MBR IE (TS 29.244 §8.2.8: "The UL/DL MBR
// fields shall be encoded as kilobits per second").
func kbpsFromBitRate(br string) uint64 {
	return bpsFromBitRate(br) / 1000
}

// bpsFromBitRate converts a TS 29.571 BitRate to bits/second for the
// NGAP BitRate (TS 38.413 §9.3.1.4).
func bpsFromBitRate(br string) uint64 {
	unit, val, err := nasAMBR(br)
	if err != nil {
		return 0
	}
	kbps := map[uint8]uint64{
		0x01: 1, 0x02: 4, 0x03: 16, 0x04: 64, 0x05: 256,
		0x06: 1e3, 0x07: 4e3, 0x08: 16e3, 0x09: 64e3, 0x0A: 256e3,
		0x0B: 1e6, 0x0C: 4e6, 0x0D: 16e6, 0x0E: 64e6, 0x0F: 256e6,
		0x10: 1e9, 0x11: 4e9, 0x12: 16e9, 0x13: 64e9, 0x14: 256e9,
	}[unit]
	return uint64(val) * kbps * 1000
}

// apiRoot reconstructs scheme://host for the Location header.
func apiRoot(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	// Hand the REAL cause to the measurement rather than making it infer
	// one from the HTTP status. This is the single failure funnel, so
	// every rejected procedure gets its 3GPP cause for free.
	if pw, ok := w.(*pmWriter); ok {
		pw.cause = cause
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}

// writeCreateErrorN1 renders the TS 29.502 V19.6.0 clause 5.2.2.2.1
// failure contract: SmContextCreateError JSON plus the codec-generated N1
// SM response as a referenced application/vnd.3gpp.5gnas body part.
func (h *Handlers) writeCreateErrorN1(w http.ResponseWriter, status int, cause, detail string, n1 []byte) {
	if pw, ok := w.(*pmWriter); ok {
		pw.cause = cause
	}
	const contentID = "n1SmMsg"
	body := gen.SmContextCreateError{
		Error:   common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail},
		N1SmMsg: &common.RefToBinaryData{ContentId: contentID},
	}
	jsonBody, err := json.Marshal(body)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"encode SmContextCreateError: "+err.Error())
		return
	}
	contentType, payload, err := sbi.BuildRelated(jsonBody, []sbi.BinaryPart{{
		ContentID: contentID, ContentType: sbi.ContentType5GNAS, Body: n1,
	}})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"encode SmContextCreateError multipart: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}
