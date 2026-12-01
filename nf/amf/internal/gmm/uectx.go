// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// UEState is the 5GMM main state (TS 24.501 §5.1.3). Slice 2c
// completes the picture: SEC-MODE-PENDING + REGISTRATION-ACCEPT-SENT
// + REGISTERED join the chain. DEREGISTERED lands when explicit
// deregister procedures are added.
type UEState int

const (
	// UEStateUnknown is the zero value — used as fsm.Initial only.
	// A persisted record never has this state.
	UEStateUnknown UEState = iota
	// UEStateRegistrationInitiated is entered on receipt of an
	// InitialUEMessage carrying a NAS Registration Request, before
	// any authentication challenge has been issued.
	UEStateRegistrationInitiated
	// UEStateRegistrationRejected is a terminal state: the AMF
	// emitted a NAS Registration Reject. The UE context is retained
	// only for audit until the configured TTL expires.
	UEStateRegistrationRejected
	// UEStateAuthPending — Auth Request sent to UE, awaiting
	// Auth Response. T3560 is armed against this transition; on
	// expiry the AMF retransmits up to N times before failing.
	UEStateAuthPending
	// UEStateAuthComplete — Auth Response validated by AUSF;
	// KAMF derived and persisted. Transient: the dispatcher
	// immediately transitions to SEC-MODE-PENDING and sends SMC.
	UEStateAuthComplete
	// UEStateSecModePending — Sec Mode Command sent (SHT=3), KNASint
	// + KNASenc derived and persisted, awaiting Sec Mode Complete.
	// T3560 armed.
	UEStateSecModePending
	// UEStateRegistrationAcceptSent — SMComplete validated and
	// Registration Accept dispatched (SHT=2, ciphered+integrity), a
	// fresh 5G-GUTI is in UECtx. T3550 armed pending Registration
	// Complete.
	UEStateRegistrationAcceptSent
	// UEStateRegistered — Registration Complete received; UE is
	// 5GMM-REGISTERED. Any AMF replica can serve this UE's next
	// NAS message from UDSF state (the north-star).
	UEStateRegistered
	// UEStateIdentificationPending — IDENTITY REQUEST sent to the UE
	// (TS 24.501 §5.4.3.2) because the Registration Request carried a
	// 5G-GUTI this AMF set cannot resolve to a SUPI. T3570 is armed;
	// on IDENTITY RESPONSE the registration resumes with the SUCI.
	UEStateIdentificationPending
)

// String implements fsm.State.
func (s UEState) String() string {
	switch s {
	case UEStateUnknown:
		return "UNKNOWN"
	case UEStateRegistrationInitiated:
		return "REGISTRATION-INITIATED"
	case UEStateRegistrationRejected:
		return "REGISTRATION-REJECTED"
	case UEStateAuthPending:
		return "AUTH-PENDING"
	case UEStateAuthComplete:
		return "AUTH-COMPLETE"
	case UEStateSecModePending:
		return "SEC-MODE-PENDING"
	case UEStateRegistrationAcceptSent:
		return "REGISTRATION-ACCEPT-SENT"
	case UEStateRegistered:
		return "REGISTERED"
	case UEStateIdentificationPending:
		return "IDENTIFICATION-PENDING"
	}
	return fmt.Sprintf("UEState(%d)", int(s))
}

// String implements fsm.State on *UECtx so the dispatcher can render
// the value in error messages / logs.
func (u *UECtx) String() string {
	if u == nil {
		return "<nil-uectx>"
	}
	return fmt.Sprintf("UECtx{amfID=%d state=%s}", u.AMFUENGAPID, u.State)
}

// UECtx is the per-UE record persisted to UDSF. Marshalled as JSON
// for slice 2a — protobuf or a binary format is a future optimisation
// once the schema is stable. The struct deliberately has no
// in-process-only fields: the only handle the AMF needs to act on
// the UE is the AMF_UE_NGAP_ID, which IS the UDSF record key.
type UECtx struct {
	// State is the current 5GMM state (TS 24.501 §5.1.3).
	State UEState `json:"state"`

	// AMFUENGAPID is the AMF-assigned UE identifier this NF set will
	// echo on every DownlinkNASTransport. Stable across AMF replicas
	// (peer pickup keys by this value).
	AMFUENGAPID int64 `json:"amfUeNgapId"`

	// RANUENGAPID is the gNB-assigned ID for the RRC connection
	// (TS 38.413 §9.3.3.5). Required on every Downlink/Uplink NAS
	// Transport so the gNB knows which UE to deliver to.
	RANUENGAPID int64 `json:"ranUeNgapId"`

	// GNBGlobalIDHex identifies which gNB initiated the UE attach —
	// matches GnbContext.GlobalGnbIDHex in nf/amf/internal/ngap.
	GNBGlobalIDHex string `json:"gnbGlobalIdHex"`

	// MobileIdentityKind is one of "SUCI", "GUTI", "IMEI" — the
	// shape of the NAS MobileIdentity5GS carried in the original
	// Registration Request (TS 24.501 §9.11.3.4). Stored verbatim
	// for diagnostics; SUPI derivation lands in slice 2b via UDM.
	MobileIdentityKind string `json:"mobileIdentityKind,omitempty"`
	// MobileIdentityHex is the raw bytes of the identity (URL-safe
	// debug rendering); slice 2b parses SUCI components.
	MobileIdentityHex string `json:"mobileIdentityHex,omitempty"`

	// RegistrationTypeRaw is the 4-bit RegistrationType5GS value
	// (initial / mobility / periodic / emergency — TS 24.501
	// §9.11.3.7).
	RegistrationTypeRaw uint8 `json:"registrationTypeRaw"`

	// RejectCause5GMM is the cause sent in the Reject — populated
	// when State == REGISTRATION-REJECTED. Useful in
	// post-mortem inspection of UDSF.
	RejectCause5GMM uint8 `json:"rejectCause5gmm,omitempty"`

	// SUPI is the canonical subscriber identifier — populated by
	// AUSF on successful 5G-AKA confirmation (TS 23.003 §2.2A).
	SUPI string `json:"supi,omitempty"`

	// AuthCtxID is the AUSF-assigned identifier for the in-flight
	// 5G-AKA run. Populated when transitioning to AUTH-PENDING;
	// echoed back to AUSF on confirmation. Cleared on AUTH-COMPLETE.
	AuthCtxID string `json:"authCtxId,omitempty"`

	// RAND is the 16-octet random challenge sent to the UE in the
	// NAS Authentication Request (TS 33.501 §6.1.3.2). Persisted so
	// a peer AMF can re-emit the same challenge on retransmit and
	// so the test fixtures can read it back for verification.
	RAND []byte `json:"rand,omitempty"`

	// AUTN is the 16-octet authentication token sent alongside RAND.
	AUTN []byte `json:"autn,omitempty"`

	// HxresStar is the truncated HRES* the AMF uses to cheap-reject
	// a bad UE response before bothering the AUSF (TS 33.501
	// §6.1.3.2.0 step 5). Persisted so a peer AMF reproducing the
	// same RAND/AUTN can perform the same check.
	HxresStar []byte `json:"hxresStar,omitempty"`

	// KAMF is the 32-octet AMF anchor key derived after a successful
	// 5G-AKA run (TS 33.501 §A.7). All subsequent NAS keys (KNASint,
	// KNASenc) derive from it.
	KAMF []byte `json:"kamf,omitempty"`

	// NAS security context — fields below populate as the SMC + Reg
	// Accept flow progresses. KNASint / KNASenc are derived from
	// KAMF + alg IDs via TS 33.501 §A.8 (ConvA8) and persisted
	// alongside the alg IDs so any AMF replica can reconstitute the
	// context.
	IntAlgID uint8  `json:"intAlgId,omitempty"`
	EncAlgID uint8  `json:"encAlgId,omitempty"`
	KNASint  []byte `json:"knasInt,omitempty"`
	KNASenc  []byte `json:"knasEnc,omitempty"`
	ULCount  uint32 `json:"ulCount,omitempty"`
	DLCount  uint32 `json:"dlCount,omitempty"`

	// GUTITMSI is the 4-byte 5G-S-TMSI portion of the 5G-GUTI the
	// AMF assigned this UE. The PLMN + RegionID + SetID + Pointer
	// part is implicit from the serving AMF set's identity and is
	// not stored per-UE.
	GUTITMSI []byte `json:"gutiTmsi,omitempty"`

	// RequestedNssai is the S-NSSAI list decoded from the REGISTRATION
	// REQUEST's Requested NSSAI IE (TS 24.501 §9.11.3.37). Empty when
	// the UE omitted the IE — slice selection then falls back to the
	// default/subscribed slice (TS 24.501 §5.5.1.2.2; the pre-decoder
	// behaviour). Feeds the NSSF NSSelectionGet requestedNssai and the
	// NSACF admission fallback.
	RequestedNssai []NssfSnssai `json:"requestedNssai,omitempty"`

	// UESecurityCapability is the complete contents of the UE Security
	// Capability IE received in the Registration Request. TS 38.413
	// §9.3.1.86 requires the security-capability bitmaps received from
	// NAS to be forwarded to NG-RAN without modification or truncation.
	// It is also replayed bit-for-bit in NAS Security Mode Command per
	// TS 24.501 §5.4.2.3.
	UESecurityCapability []byte `json:"ueSecurityCapability,omitempty"`

	// ResyncAttempted is true once a 5G-AKA re-synchronisation has
	// been run for the in-flight authentication (TS 24.501 §5.4.1.3.7
	// item f). Bounds the recovery to ONE resync round: "upon receipt
	// of two consecutive AUTHENTICATION FAILURE messages ... with
	// 5GMM cause #21 'synch failure', the network may terminate the
	// ... procedure by sending an AUTHENTICATION REJECT message"
	// (§5.4.1.3.7 NOTE 4).
	ResyncAttempted bool `json:"resyncAttempted,omitempty"`

	// NgKSI is the ngKSI this AMF selected for the in-flight / current
	// native 5G NAS security context. TS 24.501 §5.4.1.2.1: selected
	// different from the ngKSI the UE reported in its REGISTRATION
	// REQUEST, and (so repeated runs never collide) from the one last
	// used on this record.
	NgKSI uint8 `json:"ngKsi"`
	// UENgKSI is the ngKSI the UE carried in its REGISTRATION REQUEST
	// (7 = no key available) — the value the selection must avoid.
	UENgKSI uint8 `json:"ueNgKsi"`
	// KSIRetried pins that one AUTHENTICATION FAILURE #71 ("ngKSI
	// already in use", §5.4.1.3.7) has already been answered with a
	// fresh ngKSI; a second one terminates the procedure.
	KSIRetried bool `json:"ksiRetried,omitempty"`

	// AllowedNssaiJSON is the NSSF NSSelectionGet response serialised
	// as JSON, populated when Config.Nssf is configured. Empty when
	// the AMF runs without NSSF (slice 2c behaviour). The string
	// shape is opaque here; Registration Accept may parse it back to
	// re-emit the AllowedNssai IE.
	AllowedNssaiJSON string `json:"allowedNssaiJson,omitempty"`

	// UEAggregateMaximumBitRateUL/DL are the subscriber's UE-AMBR
	// retrieved from Nudm_SDM Access and Mobility Subscription Data.
	// They are persisted in bits per second so any AMF replica handling
	// a later Namf N1N2 transfer can populate NGAP without a local or
	// hard-coded fallback (TS 38.413 v19.2.0, clause 9.3.1.45).
	UEAggregateMaximumBitRateUL uint64 `json:"ueAggregateMaximumBitRateUl,omitempty"`
	UEAggregateMaximumBitRateDL uint64 `json:"ueAggregateMaximumBitRateDl,omitempty"`

	// PagingPending is true while an NGAP Paging awaits a UE response
	// — T3513 is armed. Cleared when the UE responds (TS 24.501
	// §5.6.2.2.1 stop condition), when the bounded retransmission is
	// exhausted, or when the mobile reachable timer expires.
	PagingPending bool `json:"pagingPending,omitempty"`

	// PagingRetransmits counts T3513-driven paging reinitiations
	// (TS 24.501 §5.6.2.2.1). Persisted so the bounded retransmission
	// survives pod failover.
	PagingRetransmits uint8 `json:"pagingRetransmits,omitempty"`

	// CMIdle is true after the AMF released the UE's NAS signalling
	// connection — the mobile reachable timer is armed (TS 24.501
	// §5.3.7). Cleared when a NAS signalling connection is
	// (re)established.
	CMIdle bool `json:"cmIdle,omitempty"`

	// CMIdleSince is when the NAS signalling connection was released.
	// It is the ANCHOR the mobile reachable deadline is derived from
	// (TS 24.501 §5.3.7: the timer starts when the AMF releases the
	// connection), which is why it is a field of its own rather than a
	// reuse of LastEventAt — LastEventAt moves on paging retransmits
	// and other CM-IDLE activity, and deriving from it would push the
	// deadline out every time the AMF paged a UE that never answered.
	//
	// Zero while CM-CONNECTED. See nf/amf/internal/gmm/reachability.go.
	CMIdleSince time.Time `json:"cmIdleSince,omitempty"`

	// MRExpiredAt is when the mobile reachable timer expired, i.e. when
	// the implicit de-registration timer started. Zero means the UE is
	// still in the mobile-reachable phase.
	//
	// The two phases are otherwise indistinguishable — both are
	// REGISTERED + CM-IDLE — so without this a recovery could not tell
	// which timer to rebuild, and would restart the reachability clock
	// for a UE already counting down to de-registration.
	MRExpiredAt time.Time `json:"mrExpiredAt,omitempty"`

	// IdentityRetransmits counts T3570-driven IDENTITY REQUEST
	// retransmissions (TS 24.501 §5.4.3.6 case b). Persisted so the
	// bounded retransmission survives pod failover — same convention
	// as PagingRetransmits.
	IdentityRetransmits uint8 `json:"identityRetransmits,omitempty"`

	// CUCPending is true while a CONFIGURATION UPDATE COMMAND with
	// "acknowledgement requested" awaits CONFIGURATION UPDATE
	// COMPLETE — T3555 is armed (TS 24.501 §5.4.4.2).
	CUCPending bool `json:"cucPending,omitempty"`
	// CUCRetransmits counts T3555-driven CUC retransmissions
	// (TS 24.501 §5.4.4.6 case a).
	CUCRetransmits uint8 `json:"cucRetransmits,omitempty"`
	// PendingGUTITMSI is the 5G-TMSI of the new 5G-GUTI carried in an
	// in-flight CONFIGURATION UPDATE COMMAND. GUTITMSI (the old GUTI)
	// stays authoritative until the COMPLETE arrives: "If a new
	// 5G-GUTI was included in the CONFIGURATION UPDATE COMMAND
	// message, the AMF shall consider the new 5G-GUTI as valid and the
	// old 5G-GUTI as invalid" only upon receipt of the COMPLETE
	// (TS 24.501 §5.4.4.4); until then, and after an aborted
	// procedure, "the old and the new 5G-GUTI shall be considered as
	// valid" (TS 24.501 §5.4.4.6 case b.1).
	PendingGUTITMSI []byte `json:"pendingGutiTmsi,omitempty"`
	// CUCRetxPlain is the plain (pre-security) CONFIGURATION UPDATE
	// COMMAND for the T3555 retransmission — the retransmit is
	// re-wrapped under the then-current DL NAS COUNT so the count
	// never repeats (TS 33.501 §6.4.3.1).
	CUCRetxPlain []byte `json:"cucRetxPlain,omitempty"`

	// MTDeregPending is true while a network-initiated DEREGISTRATION
	// REQUEST awaits DEREGISTRATION ACCEPT — T3522 is armed
	// (TS 24.501 §5.5.2.3.1).
	MTDeregPending bool `json:"mtDeregPending,omitempty"`
	// MTDeregRetransmits counts T3522-driven retransmissions
	// (TS 24.501 §5.5.2.3.5 case a).
	MTDeregRetransmits uint8 `json:"mtDeregRetransmits,omitempty"`
	// MTDeregRetxPlain is the plain DEREGISTRATION REQUEST for the
	// T3522 retransmission (re-wrapped per retransmit, as above).
	MTDeregRetxPlain []byte `json:"mtDeregRetxPlain,omitempty"`

	// ANReleasing is true while an AN Release (TS 23.502 §4.2.6) is in
	// flight: the UE CONTEXT RELEASE COMMAND has been persisted-before-
	// send and TWaitUECtxRelease guards the COMPLETE (TS 38.413
	// §8.3.3). Cleared when the COMPLETE arrives (UE → CM-IDLE) or the
	// guard expires (local release).
	ANReleasing bool `json:"anReleasing,omitempty"`

	// --- N2 handover (TS 38.413 §8.4, TS 23.502 §4.9.1.3) ---

	// HandoverPhase is the in-flight handover lifecycle marker: "",
	// PREPARING, EXECUTING or RELEASING-SOURCE (see gmm/handover.go).
	// Persisted so any replica — and every guard-timer expiry — can
	// re-check where the handover stands; stale fires no-op on it.
	HandoverPhase string `json:"handoverPhase,omitempty"`
	// HOSourceGnbIDHex / HOSourceRANUENGAPID pin the source side for
	// the duration of the handover (GNBGlobalIDHex / RANUENGAPID flip
	// to the target at HANDOVER NOTIFY, TS 38.413 §8.4.3.2).
	HOSourceGnbIDHex    string `json:"hoSourceGnbIdHex,omitempty"`
	HOSourceRANUENGAPID int64  `json:"hoSourceRanUeNgapId,omitempty"`
	// HOTargetGnbIDHex / HOTargetRANUENGAPID identify the target side;
	// the RAN-UE-NGAP-ID arrives with the HANDOVER REQUEST ACKNOWLEDGE
	// (TS 38.413 §9.2.3.5).
	HOTargetGnbIDHex    string `json:"hoTargetGnbIdHex,omitempty"`
	HOTargetRANUENGAPID int64  `json:"hoTargetRanUeNgapId,omitempty"`
	// HOSourceToTargetContainer is the Source to Target Transparent
	// Container from the HANDOVER REQUIRED (TS 38.413 §9.3.1.20),
	// persisted so a replica taking over mid-preparation still holds
	// the container the target consumed.
	HOSourceToTargetContainer []byte `json:"hoSourceToTargetContainer,omitempty"`
	// HOPDUSessionIDs are the PDU sessions being handed over (the
	// PDU Session Resource List of the HANDOVER REQUIRED, §9.2.3.1).
	HOPDUSessionIDs []int `json:"hoPduSessionIds,omitempty"`
	// HOAdmitted are the sessions the target admitted, each carrying
	// the re-encoded N2 SM blob for the SMF update at NOTIFY time.
	HOAdmitted []HOAdmittedSession `json:"hoAdmitted,omitempty"`
	// NCC + NH — the AMF's locally kept {NH, NCC} chain (TS 33.501
	// §6.9.2.3.3); advanced on every handover preparation, never
	// reset by an abort (an NH is never reused).
	NCC uint8  `json:"ncc,omitempty"`
	NH  []byte `json:"nh,omitempty"`

	// --- User Location Information (TS 38.413 §9.3.1.16) ---
	// Latest userLocationInformationNR reported by the NG-RAN on a
	// UE-associated message (InitialUEMessage, UplinkNASTransport,
	// Path Switch Request, Handover Notify). Persisted so location
	// consumers (Namf_Location → TS 29.572 InputData ncgi) see cell
	// granularity. Empty when the RAN never included the optional IE.

	// NRCellIDHex is the 36-bit NR Cell Identity (TS 38.413 §9.3.1.7)
	// as 9 lowercase hex chars — the TS 29.571 NrCellId string shape.
	NRCellIDHex string `json:"nrCellIdHex,omitempty"`
	// NRCGIPLMN is the NR-CGI's 3-octet BCD PLMN (TS 38.413 §9.3.1.7).
	NRCGIPLMN []byte `json:"nrCgiPlmn,omitempty"`
	// TAIPLMN + TAC are the reported TAI (TS 38.413 §9.3.3.11).
	TAIPLMN []byte `json:"taiPlmn,omitempty"`
	TAC     []byte `json:"tac,omitempty"`
	// ULIUpdatedAt is when the location above was last refreshed.
	ULIUpdatedAt time.Time `json:"uliUpdatedAt,omitempty"`

	// NonThreeGPPAccess is true when the UE registered through a
	// non-3GPP interworking node — the NG Setup peer identified itself
	// with GlobalRANNodeID choice globalN3IWF-ID (TS 38.413 §9.3.1.5 /
	// §9.3.1.57) rather than a gNB identity. Drives the CM-IDLE
	// downlink decision: NOTIFICATION (TS 24.501 §5.6.3) instead of
	// paging — an N3IWF has no paging channel.
	NonThreeGPPAccess bool `json:"non3gppAccess,omitempty"`

	// NotificationPending is true while a NOTIFICATION awaits the
	// UE's response — T3565 is armed (TS 24.501 §5.6.3.2).
	NotificationPending bool `json:"notificationPending,omitempty"`
	// NotificationRetransmits counts T3565-driven retransmissions
	// (TS 24.501 §5.6.3.4 case a).
	NotificationRetransmits uint8 `json:"notificationRetransmits,omitempty"`
	// NotificationRetxPlain is the plain NOTIFICATION for the T3565
	// retransmission (re-wrapped per retransmit under the then-current
	// DL NAS COUNT, same convention as CUCRetxPlain).
	NotificationRetxPlain []byte `json:"notificationRetxPlain,omitempty"`

	// PendingProcs queues network-initiated NAS procedures that hit a
	// CM-IDLE UE: the procedure is persisted, the UE is paged, and the
	// queue is drained when the UE re-establishes the NAS signalling
	// connection (TS 24.501 §5.4.4.1 / TS 23.502 §4.2.2.3.3 — "the AMF
	// may use the paging or notification procedure to initiate the
	// procedure"). At most one entry per procedure type; the queue dies
	// with the record (implicit de-registration) and is dropped on
	// mobile-reachable expiry — an unreachable UE keeps nothing pending.
	PendingProcs []PendingProc `json:"pendingProcs,omitempty"`

	// InitiatedAt is the wall-clock at which the AMF set first
	// received this attach attempt; preserved across re-attempts
	// from the same UE so failover audit shows the same start time.
	InitiatedAt time.Time `json:"initiatedAt"`

	// LastEventAt is the wall-clock of the most recent state
	// transition.
	LastEventAt time.Time `json:"lastEventAt"`

	// PDUSessions are the UE's established PDU sessions, each holding
	// the SMF's SM context reference so a later modify/release can be
	// addressed. Persisted so any AMF replica can drive them after
	// failover (implementation-plan Phase 4).
	PDUSessions []PDUSessionRef `json:"pduSessions,omitempty"`
}

// PDUSessionRef binds a UE's PDU session ID to the SMF SM context
// that serves it.
type PDUSessionRef struct {
	PDUSessionID int    `json:"pduSessionId"`
	SmContextRef string `json:"smContextRef"`
	DNN          string `json:"dnn"`
	// SST/SD — the session's S-NSSAI as delivered with the SMF's
	// N1N2MessageTransfer (TS 29.518 §6.1.6.2.10 N2SmInformation);
	// re-emitted in the HANDOVER REQUEST's per-session item
	// (TS 38.413 §9.2.3.4).
	SST uint8  `json:"sst,omitempty"`
	SD  []byte `json:"sd,omitempty"`
	// N2SetupTransfer is the PDU Session Resource Setup Request
	// Transfer (TS 38.413 §9.3.4.1) the SMF delivered at
	// establishment. It carries the UPF-side UL tunnel endpoint, which
	// an intra-AMF N2 handover leaves unchanged — so it is replayed
	// verbatim as the Handover Request Transfer (§9.2.3.4: "Containing
	// the PDU Session Resource Setup Request Transfer IE specified in
	// subclause 9.3.4.1").
	N2SetupTransfer []byte `json:"n2SetupTransfer,omitempty"`
}

// Codec marshals UECtx for UDSF.
type Codec struct{}

// Marshal implements fsm.StateCodec.
func (Codec) Marshal(s fsm.State) ([]byte, error) {
	u, ok := s.(*UECtx)
	if !ok {
		return nil, fmt.Errorf("gmm: Marshal expected *UECtx, got %T", s)
	}
	return json.Marshal(u)
}

// Unmarshal implements fsm.StateCodec.
func (Codec) Unmarshal(b []byte) (fsm.State, error) {
	u := &UECtx{}
	if err := json.Unmarshal(b, u); err != nil {
		return nil, err
	}
	return u, nil
}

// AllocAMFUENGAPID returns a fresh AMF_UE_NGAP_ID.
//
// The chosen space is uint40 (0..2^40-1). NGAP allows up to
// INTEGER(0..1099511627775) i.e. 2^40-1 (TS 38.413 §9.3.3.5), which
// matches our upper bound. Birthday-paradox collision probability is
// ~10^-12 at 1M concurrent UEs — multiple orders of magnitude lower
// than any realistic deployment load on a single AMF set. Avoiding a
// central counter keeps the registration hot path free of an etcd
// round-trip per attach.
func AllocAMFUENGAPID() (int64, error) {
	max := big.NewInt(1099511627776) // 2^40
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return 0, fmt.Errorf("gmm: alloc AMF_UE_NGAP_ID: %w", err)
	}
	v := n.Int64()
	if v == 0 {
		// 0 is technically valid in TS 38.413's range but is also the
		// zero value for int64; nudge to 1 so callers can use 0 as a
		// "not allocated" sentinel without ambiguity.
		v = 1
	}
	return v, nil
}

// RecordIDFor builds the UDSF record ID from an AMF_UE_NGAP_ID. The
// "ue-" prefix prevents collision with other keyspaces that might
// later share realm=amf storage=ue-ctx.
func RecordIDFor(amfUeNgapID int64) string {
	return fmt.Sprintf("ue-%020d", amfUeNgapID)
}
