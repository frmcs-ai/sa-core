// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nausf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/subscription"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// supiIdentity strips the TS 29.571 SUPI type prefix ("imsi-", "nai-",
// "gci-", "gli-") from an SBI SUPI, yielding the bare subscriber identity.
// This is the value TS 33.501 §A.7 feeds into K_AMF derivation (e.g. the
// IMSI digits) — the SBI "imsi-" prefix is a representation, not part of
// the cryptographic SUPI.
func supiIdentity(supi string) string {
	for _, p := range []string{"imsi-", "nai-", "gci-", "gli-"} {
		if strings.HasPrefix(supi, p) {
			return supi[len(p):]
		}
	}
	return supi
}

// Event types for the 5GMM FSM. Numeric values are package-internal —
// they never appear on the wire.
const (
	// EventInitialRegistration — fired by the NGAP InitialUEMessage
	// handler with a freshly-decoded NAS Registration Request.
	EventInitialRegistration = iota + 1
	// EventAuthenticationResponse — fired by the NGAP UplinkNASTransport
	// handler when an Auth Response arrives carrying RES*.
	EventAuthenticationResponse
	// EventT3560Expired — fired by the persistent scheduler when the
	// Auth Request retransmit timer expires (TS 24.501 §10.2).
	// Slice 2b records the expiry but does not retransmit (single-
	// shot reject path); slice 2c will retransmit up to N times.
	EventT3560Expired
	// EventT3550Expired — fired when the Registration Accept
	// retransmit timer expires. Slice 2c log-and-forget; full
	// retransmit logic lands when production hardening starts.
	EventT3550Expired
	// EventT3513Expired — fired when the paging retransmit timer
	// expires (TS 24.501 §10.2 Table 10.2.2). The handler reinitiates
	// paging up to NASMaxRetransmit times (TS 24.501 §5.6.2.2.1),
	// then stops paging.
	EventT3513Expired
	// EventMobileReachableExpired — fired when the mobile reachable
	// timer expires (TS 24.501 §5.3.7). The handler stops paging and
	// arms the implicit de-registration timer.
	EventMobileReachableExpired
	// EventImplicitDeregExpired — fired when the implicit
	// de-registration timer expires (TS 24.501 §5.3.7). The handler
	// implicitly de-registers the UE (tombstones its context).
	EventImplicitDeregExpired
	// EventT3570Expired — fired when the IDENTITY REQUEST retransmit
	// timer expires (TS 24.501 §5.4.3.6 case b). The handler
	// retransmits up to NASMaxRetransmit times, then aborts the
	// identification procedure and the ongoing registration.
	EventT3570Expired
	// EventT3555Expired — fired when the CONFIGURATION UPDATE
	// COMMAND retransmit timer expires (TS 24.501 §5.4.4.6 case a).
	EventT3555Expired
	// EventT3522Expired — fired when the network-initiated
	// DEREGISTRATION REQUEST retransmit timer expires (TS 24.501
	// §5.5.2.3.5 case a).
	EventT3522Expired
	// EventTHandoverPrepExpired — fired when the handover-preparation
	// guard expires with no HANDOVER REQUEST ACKNOWLEDGE from the
	// target (TS 38.413 §8.4.2; implementation-choice guard from
	// infra/timers). The handler aborts the preparation.
	EventTHandoverPrepExpired
	// EventTRelocOverallExpired — fired when the overall relocation
	// guard expires with no HANDOVER NOTIFY from the target
	// (TS 38.413 §8.4.3; implementation-choice guard). The handler
	// keeps the UE on the source and releases the target side.
	EventTRelocOverallExpired
	// EventTWaitUECtxReleaseExpired — fired when the source gNB never
	// answered the UE CONTEXT RELEASE COMMAND (TS 38.413 §8.3.3).
	// Local cleanup only.
	EventTWaitUECtxReleaseExpired
	// EventANReleaseGuardExpired — fired when the RAN never answered
	// the AN-release UE CONTEXT RELEASE COMMAND (TS 38.413 §8.3.3;
	// TS 23.502 §4.2.6). The handler enters CM-IDLE locally.
	EventANReleaseGuardExpired
	// EventT3565Expired — fired when the NOTIFICATION retransmit
	// timer expires (TS 24.501 §5.6.3.4 case a). The handler
	// retransmits up to NASMaxRetransmit times, then aborts the
	// notification procedure.
	EventT3565Expired
)

// Event data keys. Centralised so the NGAP layer and the Handler agree
// on field names without a shared struct (which would pull NGAP types
// into the gmm package).
const (
	FieldRegistrationTypeRaw = "registrationTypeRaw"
	// FieldUENgKSI — the ngKSI (0..7) the UE reported in the
	// REGISTRATION REQUEST's NAS key set identifier IE.
	FieldUENgKSI = "ueNgKsi"
	// FieldNgKSI — the ngKSI the AMF selected for the challenge.
	FieldNgKSI = "ngKsi"
	// FieldKSIRetry — set when the challenge is re-issued with a new
	// ngKSI after AUTHENTICATION FAILURE #71.
	FieldKSIRetry           = "ksiRetry"
	FieldRANUENGAPID        = "ranUeNgapId"
	FieldGNBGlobalIDHex     = "gnbGlobalIdHex"
	FieldMobileIdentityKind = "mobileIdentityKind"
	FieldMobileIdentityHex  = "mobileIdentityHex"
	// FieldResStar — 16-byte RES* delivered by the UE.
	FieldResStar = "resStar"
	// FieldRequestedNSSAI — the []NssfSnssai decoded from the
	// REGISTRATION REQUEST's Requested NSSAI IE (TS 24.501
	// §9.11.3.37); absent/nil when the UE omitted the IE.
	FieldRequestedNSSAI = "requestedNssai"
	// FieldUESecurityCapability is the complete value portion of the
	// UE Security Capability IE received in REGISTRATION REQUEST.
	FieldUESecurityCapability = "ueSecurityCapability"
	// FieldNonThreeGPP — true when the InitialUEMessage arrived over
	// a non-3GPP interworking node (the NG Setup peer identified
	// itself with GlobalRANNodeID choice globalN3IWF-ID, TS 38.413
	// §9.3.1.5).
	FieldNonThreeGPP = "non3gpp"
)

// Timer IDs. Stable strings so a peer AMF replica reading a UDSF
// record can correlate the (entity, timerID) tuple with the scheduler
// entries it inherited.
const (
	TimerT3560 = "T3560"
)

// T3560Duration is the spec default for the Auth Request retransmit
// timer (TS 24.501 §10.2). 6 seconds is the 5G value (4G used 10s).
const T3560Duration = timers.T3560

// OutcomeKind is a discriminator on what the NGAP layer should do
// with the Outcome returned by Dispatch* methods.
type OutcomeKind int

const (
	// OutcomeNone — no NAS payload to send back.
	OutcomeNone OutcomeKind = iota
	// OutcomeAuthRequest — Outcome.NASPDU is a NAS Authentication
	// Request to send via DownlinkNASTransport.
	OutcomeAuthRequest
	// OutcomeRegistrationReject — Outcome.NASPDU is a NAS
	// Registration Reject to send via DownlinkNASTransport.
	OutcomeRegistrationReject
	// OutcomeSecModeCommand — Outcome.NASPDU is a security-wrapped
	// Sec Mode Command (SHT=3) to send via DownlinkNASTransport.
	OutcomeSecModeCommand
	// OutcomeDownlinkSecure — Outcome.NASPDU is a security-wrapped
	// downlink NAS message (SHT=2). Used for Registration Accept,
	// Service Accept, and anything else post-SMC.
	OutcomeDownlinkSecure
	// OutcomeIdentityRequest — Outcome.NASPDU is a plain NAS IDENTITY
	// REQUEST (TS 24.501 §5.4.3.2) to send via DownlinkNASTransport.
	// Plain because the identification runs pre-authentication — no
	// NAS security context exists yet.
	OutcomeIdentityRequest
	// OutcomeAuthReject — Outcome.NASPDU is a plain NAS AUTHENTICATION
	// REJECT (TS 24.501 §5.4.1.3.5) terminating the 5G-AKA procedure.
	OutcomeAuthReject
	// OutcomeInitialContextSetup — Outcome.NASPDU is the secured
	// Registration Accept carried as the optional NAS-PDU in NGAP
	// INITIAL CONTEXT SETUP REQUEST. The remaining Outcome security,
	// slice, and subscription fields populate that procedure's mandatory
	// IEs (TS 38.413 §9.2.2.1).
	OutcomeInitialContextSetup
)

// Outcome is the unified return value from Dispatch* methods.
type Outcome struct {
	Kind OutcomeKind
	// AMFUENGAPID + RANUENGAPID for the DownlinkNASTransport wrapper.
	AMFUENGAPID int64
	RANUENGAPID int64
	// NASPDU is the encoded NAS payload to embed in the
	// DownlinkNASTransport. Empty when Kind == OutcomeNone.
	NASPDU []byte
	// RejectCause5GMM, when Kind == OutcomeRegistrationReject, is
	// echoed back for logging.
	RejectCause5GMM uint8
	// DrainPending is true when the UE holds queued network-initiated
	// procedures (page-then-send, TS 24.501 §5.4.4.1): the NGAP layer
	// calls RunPendingProcedures AFTER sending this outcome's downlink
	// so the DL NAS COUNT order matches the wire order.
	DrainPending bool

	// Initial Context Setup material. Populated only when Kind is
	// OutcomeInitialContextSetup and sourced from authenticated UE state
	// plus UDM/operator configuration; no NGAP-layer defaults are used.
	KgNB                        []byte
	UESecurityCapability        []byte
	AllowedNSSAI                []NssfSnssai
	UEAggregateMaximumBitRateUL uint64
	UEAggregateMaximumBitRateDL uint64
}

// RejectCausePLMNNotAllowed — TS 24.501 §9.11.3.2 cause #11.
const RejectCausePLMNNotAllowed uint8 = 11

// RejectCauseServingNetworkNotAuthorized — TS 24.501 §9.11.3.2 cause
// #73. TS 29.524 V19.0.0 §4.2.2.2 permits this cause when Nausf returns
// SERVING_NETWORK_NOT_AUTHORIZED; choosing it keeps that condition distinct
// from a generic forbidden-PLMN decision.
const RejectCauseServingNetworkNotAuthorized uint8 = 73

// RejectCauseNoNetworkSlices — TS 24.501 §9.11.3.2 cause #62
// "No network slices available". Sent when the NSACF refuses the UE
// admission on every candidate S-NSSAI (MAX_NBR_UE_REACHED).
const RejectCauseNoNetworkSlices uint8 = 62

// RejectCauseUEIdentityCannotBeDerived — TS 24.501 §9.11.3.2 cause #9
// "UE identity cannot be derived by the network". Sent when the
// IDENTITY RESPONSE does not deliver a usable SUCI (§5.5.1.2.5).
const RejectCauseUEIdentityCannotBeDerived uint8 = 9

// Registration-protocol error causes permitted by TS 24.501
// §5.5.1.2.8(b). Keeping the wire values behind names prevents NGAP
// handlers from embedding numeric causes or returning a cause outside
// the clause's closed list.
const (
	RejectCauseInvalidMandatoryInformation uint8 = 96
	RejectCauseIENotImplemented            uint8 = 99
	RejectCauseConditionalIEError          uint8 = 100
	RejectCauseProtocolErrorUnspecified    uint8 = 111
)

// NssfClient is the slim NSSF-call interface the gmm dispatcher
// consumes. Defined locally rather than importing
// nf/amf/internal/nnssf to keep the gmm package free of an
// outbound-client dependency graph — the AMF app wires the real
// nnssf.Client through an adapter.
type NssfClient interface {
	Select(ctx context.Context, nfType string, nfID uuid.UUID, tai NssfTai, info NssfSliceInfo) (*NssfAuthorizedSliceInfo, error)
}

// NssfTai / NssfSliceInfo / NssfSnssai / NssfSubscribedSnssai /
// NssfAuthorizedSliceInfo / NssfAllowedNssai / NssfAllowedSnssai
// mirror the nnssf package types byte-for-byte (same JSON tags). The
// gmm package can't import nf/amf/internal/nnssf without an import
// cycle, so the types are duplicated under different names and the
// AMF app adapts at the boundary.
type NssfTai struct {
	PlmnId struct {
		Mcc string `json:"mcc"`
		Mnc string `json:"mnc"`
	} `json:"plmnId"`
	Tac string `json:"tac"`
}
type NssfSliceInfo struct {
	RequestedNssai  []NssfSnssai           `json:"requestedNssai,omitempty"`
	SubscribedNssai []NssfSubscribedSnssai `json:"subscribedNssai,omitempty"`
}
type NssfSnssai struct {
	SST int    `json:"sst"`
	SD  string `json:"sd,omitempty"`
}
type NssfSubscribedSnssai struct {
	SubscribedSnssai  NssfSnssai `json:"subscribedSnssai"`
	DefaultIndication bool       `json:"defaultIndication,omitempty"`
}
type NssfAuthorizedSliceInfo struct {
	AllowedNssaiList []NssfAllowedNssai `json:"allowedNssaiList,omitempty"`
	TargetAmfSet     string             `json:"targetAmfSet,omitempty"`
}
type NssfAllowedNssai struct {
	AccessType        string              `json:"accessType"`
	AllowedSnssaiList []NssfAllowedSnssai `json:"allowedSnssaiList"`
}
type NssfAllowedSnssai struct {
	AllowedSnssai NssfSnssai `json:"allowedSnssai"`
}

// NsacfClient is the slim NSACF-call interface the gmm dispatcher
// consumes (Nnsacf_NSAC NumOfUEsUpdate, TS 29.536 §5.2.2.2). Defined
// locally for the same reason as NssfClient — the AMF app adapts the
// concrete nnsacf.Client at the boundary. increase=true reports a
// registered-UE INCREASE, false a DECREASE. The return value is the
// subset of S-NSSAIs the NSACF rejected (MAX_NBR_UE_REACHED); empty
// means all were admitted.
type NsacfClient interface {
	UpdateNumOfUEs(ctx context.Context, supi string, snssais []NssfSnssai, increase bool) (rejected []NssfSnssai, err error)
}

// NudmClient is the slim Nudm_UECM interface the gmm dispatcher
// consumes: register this AMF as the UE's serving AMF for 3GPP access
// (TS 29.503 §5.3.2.2.2). The concrete client (nf/amf/internal/nudm)
// carries the static registration body (amfInstanceId, guami, ratType,
// deregCallbackUri base); the dispatcher supplies the SUPI plus the
// AMF_UE_NGAP_ID, which the client folds into the per-registration
// deregCallbackUri — a later DeregistrationNotification then targets
// exactly the UE context that registration created, not whatever the
// SUPI index points to by the time it arrives (on takeover the index
// already points at the NEW context). Defined locally for the same
// reason as NssfClient.
type NudmClient interface {
	RegisterServingAMF(ctx context.Context, supi string, amfUeNgapID int64) error
	// GetAccessAndMobilitySubscriptionData retrieves the tester-provisioned
	// UE-AMBR and NSSAI together from the authoritative Nudm_SDM am-data
	// resource (local TS 29.503 clause 5.2.2.2.3).
	GetAccessAndMobilitySubscriptionData(ctx context.Context, supi string) (subscription.AccessAndMobilityData, error)
	// GetSMFSelectionSubscriptionData retrieves the tester-provisioned DNNs
	// and defaultDnnIndicator per subscribed S-NSSAI (local TS 29.503 clause
	// 5.2.2.3); PDU-session selection must not use an in-process default.
	GetSMFSelectionSubscriptionData(ctx context.Context, supi string) (subscription.SMFSelectionData, error)
}

// NASEncoder bundles the two NAS message encoders the gmm dispatcher
// needs. Injected so the gmm package stays free of a NAS-codec
// import (the codec lives in codecs/gen/nas and is wired by the
// AMF app at the boundary).
type NASEncoder struct {
	// EncodeRegistrationReject builds a NAS Registration Reject
	// (TS 24.501 §8.2.9).
	EncodeRegistrationReject func(cause5gmm uint8) ([]byte, error)
	// EncodeAuthenticationRequest builds a NAS Authentication
	// Request (TS 24.501 §8.2.1) given ngKSI (4 bits), ABBA (2
	// bytes), RAND (16 bytes), AUTN (16 bytes).
	EncodeAuthenticationRequest func(ngKSI uint8, abba, rand, autn []byte) ([]byte, error)
	// DecodeAuthenticationResponse pulls RES* out of a NAS
	// Authentication Response (TS 24.501 §8.2.2).
	DecodeAuthenticationResponse func(payload []byte) ([]byte, error)
}

// Config wires the dispatcher.
type Config struct {
	State              *state.Client
	NASCodec           NASEncoder
	Nausf              *nausf.Client
	Nssf               NssfClient    // optional — Phase-4 wiring; nil = skip NSSF query
	Nsacf              NsacfClient   // optional — nil = skip NSAC admission reporting
	Nsmf               NsmfClient    // optional — PDU-session path; nil = 5GSM UL NAS Transport rejected
	Nudm               NudmClient    // required by registration; nil makes the procedure fail closed
	Scheduler          fsm.Scheduler // optional — slice 2b uses it for T3560
	ServingNetworkName string        // TS 33.501 §6.1.1.4 SN-Name
	// Explicit operator preference, highest priority first. These are
	// intersected with the complete UE Security Capability received in
	// REGISTRATION REQUEST; no in-code algorithm default is permitted.
	NASIntegrityAlgorithmPreference []uint8
	NASCipheringAlgorithmPreference []uint8

	// NFInstanceID identifies this AMF in service-based requests such as
	// Nnssf_NSSelection. It is the registered NRF identity, not a per-UE ID.
	NFInstanceID uuid.UUID
	// ServingNfID + ServingPLMN identify this AMF to the SMF in
	// SmContextCreateData (TS 29.502 §6.1.6.2.2). Set when Nsmf is wired.
	ServingNfID uuid.UUID
	ServingPLMN SmfServingPlmn
	// SmContextStatusBase is this AMF's own base URL for the
	// smContextStatusUri callback handed to the SMF. When empty the
	// SMF simply won't notify status changes (harmless in slice 1).
	SmContextStatusBase string
	// ABBA is the 5G Anti-Bidding-down-Between-Architectures value
	// (TS 33.501 §6.1.3.2). Carried in Auth Request and folded into
	// K_AMF derivation. Convention: 0x0000 in current Rel-19.
	ABBA []byte

	// GUTI components — populated from the serving AMF set's
	// identity at construction time. Used to build the 5G-GUTI sent
	// in Registration Accept.
	GUTIPLMN     []byte // 3 octets, BCD-encoded PLMN
	GUTIRegionID byte
	GUTISetID    uint16
	GUTIPointer  byte
}

// Validate checks required fields.
func (c Config) Validate() error {
	if c.State == nil {
		return errors.New("gmm: Config.State is nil")
	}
	if c.NASCodec.EncodeRegistrationReject == nil {
		return errors.New("gmm: Config.NASCodec.EncodeRegistrationReject is nil")
	}
	if c.NASCodec.EncodeAuthenticationRequest == nil {
		return errors.New("gmm: Config.NASCodec.EncodeAuthenticationRequest is nil")
	}
	if c.NASCodec.DecodeAuthenticationResponse == nil {
		return errors.New("gmm: Config.NASCodec.DecodeAuthenticationResponse is nil")
	}
	if c.Nausf == nil {
		return errors.New("gmm: Config.Nausf is nil")
	}
	if c.ServingNetworkName == "" {
		return errors.New("gmm: Config.ServingNetworkName is empty")
	}
	if len(c.ABBA) != 2 {
		return errors.New("gmm: Config.ABBA must be 2 bytes")
	}
	if len(c.GUTIPLMN) != 3 {
		return errors.New("gmm: Config.GUTIPLMN must be 3 bytes")
	}
	return nil
}

// Dispatcher wraps a PersistentDispatcher with the 5GMM handler.
type Dispatcher struct {
	pd  *fsm.PersistentDispatcher
	cfg Config
	// pm carries the TS 28.552 registration measurements. Nil until
	// SetPM is called, and every pm method is nil-safe, so an NF that
	// has not wired telemetry degrades to no metrics rather than to a
	// panic on the request path.
	pm *RegistrationPM
	// pager reinitiates NGAP Paging on T3513 expiry. Late-bound via
	// SetPager (see timers.go); nil = re-page skipped with a warn.
	pager Pager
	// downlink pushes out-of-band downlink NAS (Identity Request
	// retransmit, CUC, MT Dereg Request). Late-bound via
	// SetDownlinkSender (see timers.go); nil = send skipped with a
	// warn.
	downlink DownlinkSender
	// hoSignal sends handover-abort NGAP messages on guard-timer
	// expiry (Handover Preparation Failure, UE Context Release
	// Command). Late-bound via SetHandoverSignaller (see handover.go);
	// nil = send skipped with a warn.
	hoSignal HandoverSignaller
	// anSignal sends the AMF-initiated AN release's UE CONTEXT
	// RELEASE COMMAND (TS 23.502 §4.2.6 step 1 alternative).
	// Late-bound via SetANReleaseSignaller (see anrelease.go).
	anSignal ANReleaseSignaller
}

// New builds a Dispatcher.
func New(cfg Config) (*Dispatcher, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	d := &Dispatcher{cfg: cfg}
	pd, err := fsm.NewPersistentDispatcher(fsm.PersistentConfig{
		State:       cfg.State,
		Realm:       "amf",
		Storage:     "ue-ctx",
		Codec:       Codec{},
		Handler:     d.handle,
		Initial:     &UECtx{State: UEStateUnknown},
		Scheduler:   cfg.Scheduler,
		ContentType: "application/json",
	})
	if err != nil {
		return nil, fmt.Errorf("gmm: build PersistentDispatcher: %w", err)
	}
	d.pd = pd
	return d, nil
}

// DispatchInitialRegistrationProtocolError terminates an initial
// registration whose REGISTRATION REQUEST was recognizable by its NAS
// header but could not be decoded. TS 24.501 §5.5.1.2.8(b) requires a
// REGISTRATION REJECT and restricts its cause to the four protocol-error
// values below; accepting no other cause here makes that requirement an
// invariant of the state transition and of the encoded reply.
func (d *Dispatcher) DispatchInitialRegistrationProtocolError(
	ctx context.Context,
	amfUeNgapID int64,
	ranUeNgapID int64,
	cause uint8,
	protocolErr error,
) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	switch cause {
	case RejectCauseInvalidMandatoryInformation,
		RejectCauseIENotImplemented,
		RejectCauseConditionalIEError,
		RejectCauseProtocolErrorUnspecified:
		// Exactly the cause set permitted by TS 24.501 §5.5.1.2.8(b).
	default:
		return nil, fmt.Errorf("gmm: cause %d is not a registration protocol-error cause", cause)
	}
	return d.reject(ctx, amfUeNgapID, ranUeNgapID, cause, protocolErr)
}

// DispatchInitialRegistration is invoked by the NGAP InitialUEMessage
// handler. Triggers the 5G-AKA challenge: calls Nausf POST to mint a
// vector, builds an Auth Request, transitions UE to AUTH-PENDING.
func (d *Dispatcher) DispatchInitialRegistration(
	ctx context.Context,
	amfUeNgapID int64,
	ranUeNgapID int64,
	gnbGlobalIDHex string,
	registrationTypeRaw uint8,
	ueNgKSI uint8,
	mobileIdentityKind string,
	mobileIdentityHex string,
	requestedNssai []NssfSnssai,
	ueSecurityCapability []byte,
	uli ULIParams,
	non3gpp bool,
) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}

	// The handler needs to call Nausf, which is I/O. We split into
	// two halves: the FIRST dispatch reads the incoming Registration
	// Request, persists initial UE state in REGISTRATION-INITIATED,
	// and the dispatcher then calls Nausf OUTSIDE the per-entity
	// lock, finally re-entering with the vector via a follow-up
	// dispatch step.
	//
	// Why split: PersistentDispatcher holds a per-entity lock for
	// the duration of a Handler call. A blocking Nausf POST inside
	// the Handler would serialise every UE attaching to this pod
	// behind a single AUSF round-trip — and worse, any HTTP timeout
	// would block the lock release. Splitting means the lock is
	// released between persist-INITIATED and persist-AUTH-PENDING,
	// which is safe because (a) the gNB cannot send a follow-up NAS
	// message for this UE before InitialContextSetupResponse (not
	// yet in scope), and (b) the entity key is AMF_UE_NGAP_ID
	// which the gNB doesn't know yet.

	// Step 1 — synthesise the EventInitialRegistration event;
	// handler stores RegistrationRequest IEs but no auth state.
	ev := fsm.Event{
		Type: EventInitialRegistration,
		Data: map[string]any{
			FieldRegistrationTypeRaw:  registrationTypeRaw,
			FieldUENgKSI:              ueNgKSI,
			FieldRANUENGAPID:          ranUeNgapID,
			FieldGNBGlobalIDHex:       gnbGlobalIDHex,
			FieldMobileIdentityKind:   mobileIdentityKind,
			FieldMobileIdentityHex:    mobileIdentityHex,
			FieldRequestedNSSAI:       requestedNssai,
			FieldUESecurityCapability: append([]byte(nil), ueSecurityCapability...),
			FieldULI:                  uli,
			FieldNonThreeGPP:          non3gpp,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: step-1 dispatch: %w", err)
	}

	// A 5G-GUTI the AMF cannot resolve to a SUPI (this AMF set keeps
	// no GUTI→SUPI index; every GUTI attach is unresolvable today)
	// triggers the identification procedure instead of the reject the
	// pre-identity slices emitted: send IDENTITY REQUEST with Identity
	// type "SUCI" and arm T3570 (TS 24.501 §5.4.3.2). The registration
	// resumes when the IDENTITY RESPONSE delivers the SUCI.
	if mobileIdentityKind == "GUTI" {
		return d.startIdentification(ctx, amfUeNgapID, ranUeNgapID)
	}

	return d.startAuthentication(ctx, amfUeNgapID, ranUeNgapID, mobileIdentityKind, mobileIdentityHex)
}

// startAuthentication runs steps 2+3 of the initial-registration flow:
// derive the SUPI-or-SUCI string, call Nausf for a 5G-AKA vector,
// build the NAS Authentication Request and persist AUTH-PENDING (which
// arms T3560). Shared by the plain-SUCI attach path and the
// identification resume path (TS 24.501 §5.4.3.4 — after the IDENTITY
// RESPONSE delivers a SUCI the ongoing registration continues).
func (d *Dispatcher) startAuthentication(
	ctx context.Context,
	amfUeNgapID int64,
	ranUeNgapID int64,
	mobileIdentityKind string,
	mobileIdentityHex string,
) (*Outcome, error) {
	// Step 2 — derive the SUPI-or-SUCI string and call Nausf.
	supiOrSuci, err := deriveSupiOrSuci(mobileIdentityKind, mobileIdentityHex)
	if err != nil {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCauseUEIdentityCannotBeDerived,
			fmt.Errorf("gmm: derive supiOrSuci: %w", err))
	}
	vec, err := d.cfg.Nausf.Authenticate(ctx, supiOrSuci, d.cfg.ServingNetworkName)
	if err != nil {
		wrapped := fmt.Errorf("gmm: nausf Authenticate supi=%q snn=%q: %w",
			supiOrSuci, d.cfg.ServingNetworkName, err)
		if cause, ok := registrationRejectCauseForNausfError(err); ok {
			return d.reject(ctx, amfUeNgapID, ranUeNgapID, cause, wrapped)
		}
		// TS 29.524 V19.0.0 §4.2.2.2 NOTE 2: USER_NOT_FOUND and
		// the other non-serving-network Nausf failures have no 5GMM-cause
		// mapping because the AMF sends AUTHENTICATION REJECT, whose TS
		// 24.501 §8.2.5 wire model has no 5GMM Cause IE.
		slog.Default().Warn("gmm: Nausf rejected authentication",
			"amfUeNgapId", amfUeNgapID, "reason", wrapped.Error())
		return d.authReject(ctx, amfUeNgapID, ranUeNgapID, AuthRejectNo5GMMCause)
	}

	// Step 3 — build the NAS Auth Request and arm T3560. The
	// internalAuthEvent carries the vector into the handler which
	// persists it under the lock. ngKSI per TS 24.501 §5.4.1.2.1:
	// different from the UE's reported one and from this record's
	// last — a fixed value collided ("ngKSI already in use") whenever
	// a UE re-authenticated while still holding the previous context.
	var ngKSI uint8 = 1
	if u, lerr := LoadUECtx(ctx, d.cfg.State, amfUeNgapID); lerr == nil {
		ngKSI = selectNgKSI(u.UENgKSI, u.NgKSI)
	}
	authReq, err := d.cfg.NASCodec.EncodeAuthenticationRequest(ngKSI, d.cfg.ABBA, vec.RAND, vec.AUTN)
	if err != nil {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCausePLMNNotAllowed,
			fmt.Errorf("gmm: encode AuthRequest: %w", err))
	}

	ev2 := fsm.Event{
		Type: internalEventStoreAuthVector,
		Data: map[string]any{
			"authCtxId":   vec.AuthCtxID,
			"rand":        vec.RAND,
			"autn":        vec.AUTN,
			"hxresStar":   vec.HxresStar,
			"ranUeNgapId": ranUeNgapID,
			FieldNgKSI:    ngKSI,
		},
		// Reply chan is closed; the Handler doesn't reply for this
		// internal event — it just persists state and arms T3560.
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev2); err != nil {
		return nil, fmt.Errorf("gmm: step-3 dispatch: %w", err)
	}

	return &Outcome{
		Kind:        OutcomeAuthRequest,
		AMFUENGAPID: amfUeNgapID,
		RANUENGAPID: ranUeNgapID,
		NASPDU:      authReq,
	}, nil
}

func registrationRejectCauseForNausfError(err error) (uint8, bool) {
	if nausf.IsProblemCause(err, nausf.CauseServingNetworkNotAuthorized) {
		return RejectCauseServingNetworkNotAuthorized, true
	}
	return 0, false
}

// OnTimerExpired is wired as the scheduler.Config.OnFire callback.
// Routes the timer event back through the PersistentDispatcher under
// the per-entity lock, then executes any follow-up I/O the handler
// requested via a timerFollowUp reply (T3513 re-page, implicit-dereg
// SBI cleanup) OUTSIDE the lock.
func (d *Dispatcher) OnTimerExpired(ctx context.Context, entityKey string, ev fsm.Event) {
	reply, err := d.pd.Dispatch(ctx, entityKey, ev)
	if err != nil {
		slog.Default().Warn("gmm: timer event dispatch failed",
			"entityKey", entityKey, "event", ev.Type, "err", err)
		return
	}
	if fu, ok := reply.(timerFollowUp); ok {
		d.runTimerFollowUp(ctx, entityKey, fu)
	}
}

// DispatchSecuredUplink is the routing entry for any
// security-wrapped uplink NAS message. It loads the UE record once
// to determine the UE's current 5GMM state, then forwards to the
// appropriate Dispatch* method. The downstream methods do their own
// unwrap (re-loading the record); the cost is one extra UDSF read,
// which keeps each handler self-contained.
//
// Routing matrix (TS 24.501 §5):
//
//	SEC-MODE-PENDING           → DispatchSecModeComplete
//	REGISTRATION-ACCEPT-SENT   → DispatchRegistrationComplete
//	REGISTERED                 → DispatchServiceRequest (slice-2c
//	                             only handles ServiceRequest here)
//	any other                  → drop with err
func (d *Dispatcher) DispatchSecuredUplink(ctx context.Context, amfUeNgapID, ranUeNgapID int64, securePDU []byte) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	rec, err := d.cfg.State.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return nil, fmt.Errorf("gmm: route uplink — load UE ctx: %w", err)
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return nil, fmt.Errorf("gmm: route uplink — decode UE ctx: %w", err)
	}
	switch u.State {
	case UEStateSecModePending:
		return d.DispatchSecModeComplete(ctx, amfUeNgapID, ranUeNgapID, securePDU)
	case UEStateRegistrationAcceptSent:
		return d.DispatchRegistrationComplete(ctx, amfUeNgapID, securePDU)
	case UEStateRegistered:
		// A REGISTERED UE sends both Service Requests and 5GSM
		// carriers (UL NAS Transport). Unwrap once to read the inner
		// 5GMM message type, then route (TS 24.501 §8.2).
		sec := securityCtxFromUE(u)
		plain, err := UnwrapUplinkSecure(sec, securePDU)
		if err != nil {
			return nil, fmt.Errorf("gmm: unwrap REGISTERED uplink: %w", err)
		}
		if len(plain) < 3 || plain[0] != 0x7e {
			return nil, fmt.Errorf("gmm: REGISTERED uplink not a 5GMM message (% x)", plain[:min3(len(plain), 6)])
		}
		switch plain[2] {
		case 0x4c: // Service Request (TS 24.501 §8.2.16)
			return d.DispatchServiceRequest(ctx, amfUeNgapID, ranUeNgapID, securePDU)
		case ulNASTransportMsgType: // UL NAS Transport (§8.2.10)
			return d.DispatchULNASTransport(ctx, amfUeNgapID, ranUeNgapID, u, plain)
		case deregRequestMsgType: // Deregistration request, UE originating (§5.5.2.2)
			return d.DispatchDeregistration(ctx, amfUeNgapID, ranUeNgapID, securePDU)
		case cucCompleteMsgType: // Configuration update complete (§5.4.4.4)
			return d.DispatchConfigurationUpdateComplete(ctx, amfUeNgapID, ranUeNgapID, securePDU)
		case mtDeregAcceptMsgType: // Deregistration accept, UE terminated (§5.5.2.3.3)
			return d.DispatchMTDeregistrationAccept(ctx, amfUeNgapID, ranUeNgapID, securePDU)
		case notificationRespMsgType: // Notification response (§5.6.3.3)
			return d.DispatchNotificationResponse(ctx, amfUeNgapID, ranUeNgapID, securePDU)
		default:
			return nil, fmt.Errorf("gmm: REGISTERED uplink message type %#x — no handler", plain[2])
		}
	default:
		return nil, fmt.Errorf("gmm: secured uplink in state %s — no handler", u.State)
	}
}

// securityCtxFromUE builds a SecurityContext from a persisted UE
// context — the read side of the NAS security state (TS 33.501 §6.4).
func securityCtxFromUE(u *UECtx) *SecurityContext {
	return &SecurityContext{
		KNASint:  u.KNASint,
		KNASenc:  u.KNASenc,
		IntAlgID: u.IntAlgID,
		EncAlgID: u.EncAlgID,
		ULCount:  u.ULCount,
		DLCount:  u.DLCount,
	}
}

// DispatchAuthenticationResponse is invoked by the NGAP UplinkNASTransport
// handler when an Auth Response arrives. Extracts RES*, calls Nausf
// PUT, on success derives KAMF and transitions UE to AUTH-COMPLETE.
// Slice 2b then emits a placeholder Registration Reject (cause #22).
func (d *Dispatcher) DispatchAuthenticationResponse(
	ctx context.Context,
	amfUeNgapID int64,
	ranUeNgapID int64,
	resStar []byte,
) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	if len(resStar) != 16 {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCausePLMNNotAllowed,
			fmt.Errorf("gmm: RES* length=%d, want 16", len(resStar)))
	}

	// Load the UE record to recover AuthCtxID + HXRES* + RAND.
	rec, err := d.cfg.State.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCausePLMNNotAllowed,
			fmt.Errorf("gmm: load UE ctx: %w", err))
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCausePLMNNotAllowed,
			fmt.Errorf("gmm: decode UE ctx: %w", err))
	}
	if u.State != UEStateAuthPending {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCausePLMNNotAllowed,
			fmt.Errorf("gmm: UE state=%s, want AUTH-PENDING", u.State))
	}

	// Cheap reject: verify HXRES* before bothering AUSF
	// (TS 33.501 §6.1.3.2.0 step 5).
	expected := truncSHA256(u.RAND, resStar)
	if !bytesEqual(expected, u.HxresStar) {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCausePLMNNotAllowed,
			fmt.Errorf("gmm: HXRES* mismatch"))
	}

	// Forward RES* to AUSF for the final validation.
	res, err := d.cfg.Nausf.Confirm5GAKA(ctx, u.AuthCtxID, resStar)
	if err != nil {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCausePLMNNotAllowed,
			fmt.Errorf("gmm: nausf Confirm5GAKA: %w", err))
	}

	// Derive K_AMF (TS 33.501 §A.7). P0 is the SUPI *identity* — for an
	// IMSI-based SUPI that is the bare IMSI digits, NOT the TS 29.571 SBI
	// representation "imsi-<digits>". The UE (ME) derives K_AMF from the
	// bare identity, so including the "imsi-" type prefix here diverges
	// K_AMF → K_NASint and every NAS integrity check (Security Mode
	// Complete onward) fails to verify.
	kamf, err := mmt_crypto.ConvA7(res.KSEAF, []byte(supiIdentity(res.SUPI)), d.cfg.ABBA)
	if err != nil {
		return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCausePLMNNotAllowed,
			fmt.Errorf("gmm: derive KAMF: %w", err))
	}

	// Persist AUTH-COMPLETE state + cancel T3560.
	ev := fsm.Event{
		Type: internalEventAuthComplete,
		Data: map[string]any{
			"supi":        res.SUPI,
			"kamf":        kamf,
			"ranUeNgapId": ranUeNgapID,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist AUTH-COMPLETE: %w", err)
	}

	// Slice 2c: AUTH-COMPLETE immediately flows into Sec Mode
	// Command. We release the per-entity lock between the two
	// PersistentDispatcher entries so the NAS-key derivation +
	// SMC NAS-MAC computation doesn't serialise other UEs.
	return d.DispatchAuthCompleteFollowUp(ctx, amfUeNgapID)
}

// reject is a fallthrough helper: persists REGISTRATION-REJECTED and
// returns the Outcome the caller should send. logErr is the
// underlying reason — it is logged for operator visibility and
// stored in the UE record's RejectReason field (slice-2c addition)
// so post-mortem inspection of UDSF reveals why authentication
// failed.
func (d *Dispatcher) reject(ctx context.Context, amfUeNgapID, ranUeNgapID int64, cause uint8, logErr error) (*Outcome, error) {
	// TS 28.552 5.1.1.1 RM.RegFailNbr, labelled by 5GMM cause. The cause
	// is the whole value of this counter: "registrations are failing" is
	// a symptom, "cause 22 congestion" is a diagnosis.
	d.obsRegFailure(nil, strconv.Itoa(int(cause)))
	if logErr != nil {
		slog.Default().Warn("gmm: rejecting UE attach",
			"amfUeNgapId", amfUeNgapID,
			"cause5gmm", cause,
			"reason", logErr.Error())
	}
	rejectPDU, err := d.cfg.NASCodec.EncodeRegistrationReject(cause)
	if err != nil {
		return nil, fmt.Errorf("gmm: encode Reject: %w", err)
	}
	ev := fsm.Event{
		Type: internalEventForceReject,
		Data: map[string]any{
			"cause":       cause,
			"ranUeNgapId": ranUeNgapID,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist REJECTED: %w", err)
	}
	return &Outcome{
		Kind:            OutcomeRegistrationReject,
		AMFUENGAPID:     amfUeNgapID,
		RANUENGAPID:     ranUeNgapID,
		NASPDU:          rejectPDU,
		RejectCause5GMM: cause,
	}, nil
}

// Internal events — never crossed the wire. Numbered above the
// public event constants.
const (
	internalEventStoreAuthVector = 100 + iota
	internalEventAuthComplete
	internalEventForceReject
	internalEventTransitionSecModePending
	internalEventTransitionRegAcceptSent
	internalEventTransitionRegistered
	internalEventAdvanceCounters
	internalEventRecordPDUSession
	internalEventPagingStarted
	internalEventNASConnRelease
	internalEventStartIdentification
	internalEventIdentityResolved
	internalEventCUCSent
	internalEventCUCComplete
	internalEventMTDeregSent
	internalEventMTDeregComplete
	internalEventHOPrepare
	internalEventHOExecute
	internalEventHONotifySwitch
	internalEventHOSourceReleased
	internalEventHOAbort
	internalEventRecordN2Transfer
	internalEventANReleaseStarted
	internalEventANReleaseComplete
	internalEventLocalDereg
	internalEventPathSwitch
	internalEventAuthResync
	internalEventULIUpdate
	internalEventNotificationSent
	internalEventNotificationDone
	internalEventProcQueued
	internalEventProcsDrained
	internalEventSecureN1SM
)

// handle is the fsm.Handler.
func (d *Dispatcher) handle(st fsm.State, ev fsm.Event) fsm.Action {
	u, ok := st.(*UECtx)
	if !ok {
		return fsm.Action{}
	}
	switch ev.Type {
	case EventInitialRegistration:
		return d.handleInitialRegistration(u, ev)
	case internalEventStoreAuthVector:
		return d.handleStoreAuthVector(u, ev)
	case internalEventAuthComplete:
		return d.handleAuthComplete(u, ev)
	case internalEventForceReject:
		return d.handleForceReject(u, ev)
	case internalEventTransitionSecModePending:
		return d.handleTransitionSecModePending(u, ev)
	case internalEventTransitionRegAcceptSent:
		return d.handleTransitionRegAcceptSent(u, ev)
	case internalEventTransitionRegistered:
		return d.handleTransitionRegistered(u, ev)
	case internalEventAdvanceCounters:
		return d.handleAdvanceCounters(u, ev)
	case internalEventRecordPDUSession:
		return d.handleRecordPDUSession(u, ev)
	case internalEventPagingStarted:
		return d.handlePagingStarted(u, ev)
	case internalEventNASConnRelease:
		return d.handleNASConnRelease(u, ev)
	case internalEventStartIdentification:
		return d.handleStartIdentification(u, ev)
	case internalEventIdentityResolved:
		return d.handleIdentityResolved(u, ev)
	case internalEventCUCSent:
		return d.handleCUCSent(u, ev)
	case internalEventCUCComplete:
		return d.handleCUCComplete(u, ev)
	case internalEventMTDeregSent:
		return d.handleMTDeregSent(u, ev)
	case internalEventMTDeregComplete:
		return d.handleMTDeregComplete(u, ev)
	case internalEventHOPrepare:
		return d.handleHOPrepare(u, ev)
	case internalEventHOExecute:
		return d.handleHOExecute(u, ev)
	case internalEventHONotifySwitch:
		return d.handleHONotifySwitch(u, ev)
	case internalEventHOSourceReleased:
		return d.handleHOSourceReleased(u, ev)
	case internalEventHOAbort:
		return d.handleHOAbort(u, ev)
	case internalEventRecordN2Transfer:
		return d.handleRecordN2Transfer(u, ev)
	case internalEventANReleaseStarted:
		return d.handleANReleaseStarted(u, ev)
	case internalEventANReleaseComplete:
		return d.handleANReleaseComplete(u, ev)
	case internalEventLocalDereg:
		return d.handleLocalDereg(u, ev)
	case internalEventPathSwitch:
		return d.handlePathSwitch(u, ev)
	case internalEventAuthResync:
		return d.handleAuthResync(u, ev)
	case internalEventULIUpdate:
		return d.handleULIUpdate(u, ev)
	case internalEventNotificationSent:
		return d.handleNotificationSent(u, ev)
	case internalEventNotificationDone:
		return d.handleNotificationDone(u, ev)
	case internalEventProcQueued:
		return d.handleProcQueued(u, ev)
	case internalEventProcsDrained:
		return d.handleProcsDrained(u, ev)
	case internalEventSecureN1SM:
		return d.handleSecureN1SM(u, ev)
	case EventT3565Expired:
		return d.handleT3565Expired(u, ev)
	case EventANReleaseGuardExpired:
		return d.handleANReleaseGuardExpired(u, ev)
	case EventTHandoverPrepExpired:
		return d.handleTHandoverPrepExpired(u, ev)
	case EventTRelocOverallExpired:
		return d.handleTRelocOverallExpired(u, ev)
	case EventTWaitUECtxReleaseExpired:
		return d.handleTWaitUECtxReleaseExpired(u, ev)
	case EventT3570Expired:
		return d.handleT3570Expired(u, ev)
	case EventT3555Expired:
		return d.handleT3555Expired(u, ev)
	case EventT3522Expired:
		return d.handleT3522Expired(u, ev)
	case EventT3513Expired:
		return d.handleT3513Expired(u, ev)
	case EventMobileReachableExpired:
		return d.handleMobileReachableExpired(u, ev)
	case EventImplicitDeregExpired:
		return d.handleImplicitDeregExpired(u, ev)
	case EventT3560Expired, EventT3550Expired:
		// Slice 2c: log-and-forget. Retransmit logic + N-strike
		// abort lands when production hardening starts.
		return fsm.Action{}
	}
	return fsm.Action{}
}

func (d *Dispatcher) handleTransitionSecModePending(u *UECtx, ev fsm.Event) fsm.Action {
	now := time.Now().UTC()
	next := *u // shallow copy
	next.State = UEStateSecModePending
	next.IntAlgID = getU8(ev.Data, "intAlgId")
	next.EncAlgID = getU8(ev.Data, "encAlgId")
	next.KNASint = getBytes(ev.Data, "knasInt")
	next.KNASenc = getBytes(ev.Data, "knasEnc")
	next.DLCount = getU32(ev.Data, "dlCount")
	if nssai := getStr(ev.Data, "allowedNssaiJSON"); nssai != "" {
		next.AllowedNssaiJSON = nssai
	}
	next.UEAggregateMaximumBitRateUL = getU64(ev.Data, "ueAmbrUL")
	next.UEAggregateMaximumBitRateDL = getU64(ev.Data, "ueAmbrDL")
	next.LastEventAt = now
	// Re-arm T3560 against SMC (TS 24.501 §5.4.2.3 — T3560 covers
	// Auth + SMC retransmits). Slice 2c keeps the same timer ID for
	// simplicity; the spec actually distinguishes Auth and SMC
	// expiries by where they fire in the FSM, which we capture via
	// the UE state when the handler runs.
	timers := []fsm.TimerOp{{
		ID:     TimerT3560,
		After:  T3560Duration,
		OnFire: fsm.Event{Type: EventT3560Expired},
	}}
	return fsm.Action{Next: &next, Timers: timers}
}

func (d *Dispatcher) handleTransitionRegAcceptSent(u *UECtx, ev fsm.Event) fsm.Action {
	now := time.Now().UTC()
	next := *u
	next.State = UEStateRegistrationAcceptSent
	next.ULCount = getU32(ev.Data, "ulCount")
	next.DLCount = getU32(ev.Data, "dlCount")
	next.GUTITMSI = getBytes(ev.Data, "gutiTmsi")
	next.LastEventAt = now
	// Cancel T3560 (the prior SMC retransmit) and arm T3550 (the
	// Registration Accept retransmit, TS 24.501 §5.5.1.2).
	timers := []fsm.TimerOp{
		{ID: TimerT3560, Cancel: true},
		{ID: TimerT3550, After: T3550Duration, OnFire: fsm.Event{Type: EventT3550Expired}},
	}
	return fsm.Action{Next: &next, Timers: timers}
}

func (d *Dispatcher) handleTransitionRegistered(u *UECtx, ev fsm.Event) fsm.Action {
	now := time.Now().UTC()
	next := *u
	next.State = UEStateRegistered
	// TS 28.552 5.1.1.1: the registration SUCCEEDS here, not at Accept.
	// Measuring at Accept-sent would report success for a UE that never
	// sent Registration Complete, which is precisely the failure a
	// congested RAN produces.
	d.obsRegSuccess(u)
	next.ULCount = getU32(ev.Data, "ulCount")
	next.LastEventAt = now
	timers := []fsm.TimerOp{{ID: TimerT3550, Cancel: true}}
	return fsm.Action{Next: &next, Timers: timers}
}

func (d *Dispatcher) handleAdvanceCounters(u *UECtx, ev fsm.Event) fsm.Action {
	now := time.Now().UTC()
	next := *u
	if ul, ok := ev.Data["ulCount"]; ok {
		next.ULCount = toU32(ul)
	}
	if dl, ok := ev.Data["dlCount"]; ok {
		next.DLCount = toU32(dl)
	}
	next.LastEventAt = now
	// An integrity-checked uplink (Service Request) means the UE
	// responded to any in-flight paging and a NAS signalling
	// connection is (re)established — stop T3513 (TS 24.501
	// §5.6.2.2.1) and the reachability timers (TS 24.501 §5.3.7).
	return fsm.Action{Next: &next, Timers: reachabilityStops(u, &next)}
}

func toU32(v any) uint32 {
	switch x := v.(type) {
	case uint32:
		return x
	case int:
		return uint32(x)
	case int64:
		return uint32(x)
	}
	return 0
}

func getU32(m map[string]any, k string) uint32 {
	if v, ok := m[k]; ok {
		return toU32(v)
	}
	return 0
}

func getU64(m map[string]any, k string) uint64 {
	switch v := m[k].(type) {
	case uint64:
		return v
	case uint32:
		return uint64(v)
	case int:
		if v >= 0 {
			return uint64(v)
		}
	case int64:
		if v >= 0 {
			return uint64(v)
		}
	}
	return 0
}

func (d *Dispatcher) handleInitialRegistration(u *UECtx, ev fsm.Event) fsm.Action {
	now := time.Now().UTC()
	initiated := u.InitiatedAt
	if initiated.IsZero() {
		initiated = now
	}
	next := &UECtx{
		State:                UEStateRegistrationInitiated,
		AMFUENGAPID:          u.AMFUENGAPID,
		RANUENGAPID:          getI64(ev.Data, FieldRANUENGAPID),
		GNBGlobalIDHex:       getStr(ev.Data, FieldGNBGlobalIDHex),
		MobileIdentityKind:   getStr(ev.Data, FieldMobileIdentityKind),
		MobileIdentityHex:    getStr(ev.Data, FieldMobileIdentityHex),
		RegistrationTypeRaw:  getU8(ev.Data, FieldRegistrationTypeRaw),
		UENgKSI:              getU8(ev.Data, FieldUENgKSI),
		NgKSI:                u.NgKSI,
		RequestedNssai:       getSnssais(ev.Data, FieldRequestedNSSAI),
		UESecurityCapability: getBytes(ev.Data, FieldUESecurityCapability),
		NonThreeGPPAccess:    getBool(ev.Data, FieldNonThreeGPP),
		InitiatedAt:          initiated,
		LastEventAt:          now,
	}
	if uli := getULI(ev.Data, FieldULI); !uli.Empty() {
		applyULI(next, uli)
	}
	return fsm.Action{Next: next}
}

func (d *Dispatcher) handleStoreAuthVector(u *UECtx, ev fsm.Event) fsm.Action {
	now := time.Now().UTC()
	next := &UECtx{
		State:                UEStateAuthPending,
		AMFUENGAPID:          u.AMFUENGAPID,
		RANUENGAPID:          getI64(ev.Data, "ranUeNgapId"),
		GNBGlobalIDHex:       u.GNBGlobalIDHex,
		MobileIdentityKind:   u.MobileIdentityKind,
		MobileIdentityHex:    u.MobileIdentityHex,
		RegistrationTypeRaw:  u.RegistrationTypeRaw,
		RequestedNssai:       u.RequestedNssai,
		UESecurityCapability: append([]byte(nil), u.UESecurityCapability...),
		ResyncAttempted:      u.ResyncAttempted || getBool(ev.Data, "resync"),
		KSIRetried:           u.KSIRetried || getBool(ev.Data, FieldKSIRetry),
		UENgKSI:              u.UENgKSI,
		NgKSI:                ngKSIOr(ev.Data, u.NgKSI),
		AuthCtxID:            getStr(ev.Data, "authCtxId"),
		RAND:                 getBytes(ev.Data, "rand"),
		AUTN:                 getBytes(ev.Data, "autn"),
		HxresStar:            getBytes(ev.Data, "hxresStar"),
		InitiatedAt:          u.InitiatedAt,
		LastEventAt:          now,
	}
	carryAccessAndLocation(next, u)
	// Arm T3560 if a scheduler is configured. The Handler returns the
	// TimerOp; the PersistentDispatcher delegates it to the scheduler
	// AFTER the state write — so the timer is only armed if the UDSF
	// PUT succeeds, eliminating the timer-without-state inconsistency.
	timers := []fsm.TimerOp{{
		ID:     TimerT3560,
		After:  T3560Duration,
		OnFire: fsm.Event{Type: EventT3560Expired},
	}}
	return fsm.Action{Next: next, Timers: timers}
}

func (d *Dispatcher) handleAuthComplete(u *UECtx, ev fsm.Event) fsm.Action {
	now := time.Now().UTC()
	next := &UECtx{
		State:                UEStateAuthComplete,
		AMFUENGAPID:          u.AMFUENGAPID,
		RANUENGAPID:          getI64(ev.Data, "ranUeNgapId"),
		GNBGlobalIDHex:       u.GNBGlobalIDHex,
		MobileIdentityKind:   u.MobileIdentityKind,
		MobileIdentityHex:    u.MobileIdentityHex,
		RegistrationTypeRaw:  u.RegistrationTypeRaw,
		RequestedNssai:       u.RequestedNssai,
		UESecurityCapability: append([]byte(nil), u.UESecurityCapability...),
		NgKSI:                u.NgKSI,
		UENgKSI:              u.UENgKSI,
		SUPI:                 getStr(ev.Data, "supi"),
		// AuthCtxID intentionally cleared — AUSF wiped it on success
		// (TS 29.509 §6.1.3.2.1).
		KAMF:        getBytes(ev.Data, "kamf"),
		InitiatedAt: u.InitiatedAt,
		LastEventAt: now,
	}
	carryAccessAndLocation(next, u)
	// Cancel T3560.
	timers := []fsm.TimerOp{{ID: TimerT3560, Cancel: true}}
	return fsm.Action{Next: next, Timers: timers}
}

func (d *Dispatcher) handleForceReject(u *UECtx, ev fsm.Event) fsm.Action {
	now := time.Now().UTC()
	cause := getU8(ev.Data, "cause")
	next := &UECtx{
		State:               UEStateRegistrationRejected,
		AMFUENGAPID:         u.AMFUENGAPID,
		RANUENGAPID:         getI64(ev.Data, "ranUeNgapId"),
		GNBGlobalIDHex:      u.GNBGlobalIDHex,
		MobileIdentityKind:  u.MobileIdentityKind,
		MobileIdentityHex:   u.MobileIdentityHex,
		RegistrationTypeRaw: u.RegistrationTypeRaw,
		RejectCause5GMM:     cause,
		SUPI:                u.SUPI,
		InitiatedAt:         u.InitiatedAt,
		LastEventAt:         now,
	}
	carryAccessAndLocation(next, u)
	// Cancel T3560 if armed.
	timers := []fsm.TimerOp{{ID: TimerT3560, Cancel: true}}
	return fsm.Action{Next: next, Timers: timers}
}

// --- helpers ---

// carryAccessAndLocation copies the access-type marker and the last
// reported user location onto a freshly-built successor context —
// used by the handlers that rebuild the UECtx field-by-field instead
// of shallow-copying (auth vector store, auth complete, force reject).
func carryAccessAndLocation(dst, src *UECtx) {
	dst.NonThreeGPPAccess = src.NonThreeGPPAccess
	dst.NRCellIDHex = src.NRCellIDHex
	dst.NRCGIPLMN = src.NRCGIPLMN
	dst.TAIPLMN = src.TAIPLMN
	dst.TAC = src.TAC
	dst.ULIUpdatedAt = src.ULIUpdatedAt
}

// deriveSupiOrSuci builds the SupiOrSuci string passed to Nausf.
//
//	SUCI: "suci-0-<MCC>-<MNC>-<routing>-<schemeID>-<hnpkID>-<schemeOutput>"
//	      (TS 29.503 §6.1.2.2 / §6.1.3.2 — "nai" SUCI format).
//	GUTI: requires AMF-side lookup to SUPI, which slice 2c will wire
//	      (UDM UECM context retrieval). Slice 2b accepts SUCI only.
//
// For test fixtures we accept a special pre-canned format where the
// hex blob, when decoded as a NULL-scheme SUCI carrying an IMSI in
// clear, can be rendered to the canonical string AUSF expects.
//
// We deliberately keep the parser minimal: just enough to drive the
// happy path. Slice 2c hardens this.
func deriveSupiOrSuci(kind, hexBlob string) (string, error) {
	switch kind {
	case "SUCI":
		return parseNullSchemeSUCI(hexBlob)
	case "GUTI":
		return "", errors.New("gmm: GUTI-based attach not yet supported (slice 2c)")
	default:
		return "", fmt.Errorf("gmm: mobile-identity kind %q not supported", kind)
	}
}

// parseNullSchemeSUCI takes the hex bytes of a NAS MobileIdentity5GS
// carrying a SUCI (type 1) in null protection scheme (TS 23.003
// §28.7.2 Format A) and returns the equivalent IMSI-form SUPI string
// "imsi-<MCC><MNC><MSIN>".
//
// AUSF (TS 29.509) accepts both SUCI and SUPI on SupiOrSuci, but our
// AUSF currently rejects SUCI strings with 501 (deconcealment is a
// follow-up phase). For null scheme the AMF can perform the trivial
// "decoding" locally — the IMSI is already in the clear inside the
// SUCI. ECIES Profile A/B SUCI deconcealment requires UDM support
// and lands together with that work.
//
// Layout (slice-2b expects):
//
//	byte 0           : 0x01 (type-of-identity = SUCI, supiFormat=0)
//	bytes 1..3       : MCC+MNC, 3 BCD octets (TS 24.501 §9.11.3.4)
//	bytes 4..5       : Routing Indicator (2 BCD octets, packed)
//	byte 6           : Protection Scheme ID (low nibble; must be 0)
//	byte 7           : Home Network Public Key ID
//	bytes 8..        : Scheme Output = BCD-encoded MSIN
func parseNullSchemeSUCI(hexBlob string) (string, error) {
	raw, err := hex.DecodeString(hexBlob)
	if err != nil {
		return "", fmt.Errorf("hex decode: %w", err)
	}
	if len(raw) < 9 {
		return "", fmt.Errorf("SUCI too short: %d bytes", len(raw))
	}
	if raw[0]&0x07 != 1 {
		return "", fmt.Errorf("not a SUCI (type=%d)", raw[0]&0x07)
	}
	if raw[6]&0x0f != 0 {
		return "", fmt.Errorf("scheme %d != 0 (null) — slice 2b expects clear-text IMSI", raw[6]&0x0f)
	}
	mcc, mnc := decodeBCDPLMN(raw[1:4])
	msin := decodeBCDMSIN(raw[8:])
	return fmt.Sprintf("imsi-%s%s%s", mcc, mnc, msin), nil
}

// decodeBCDPLMN takes 3 BCD-encoded PLMN octets (TS 24.008 §10.5.1.3)
// and renders (mcc, mnc) as decimal strings.
//
// Octet 1: digit2 << 4 | digit1                  → MCC[0], MCC[1]
// Octet 2: MNC[2] << 4 | digit3                  → MCC[2], MNC[2]
// Octet 3: digit2 << 4 | digit1 of MNC           → MNC[0], MNC[1]
// MNC[2] == 0xF means 2-digit MNC.
func decodeBCDPLMN(b []byte) (mcc, mnc string) {
	mccDigits := []byte{b[0] & 0x0f, b[0] >> 4, b[1] & 0x0f}
	mncDigit3 := b[1] >> 4
	mncDigits := []byte{b[2] & 0x0f, b[2] >> 4, mncDigit3}
	mcc = string([]byte{'0' + mccDigits[0], '0' + mccDigits[1], '0' + mccDigits[2]})
	if mncDigits[2] == 0xf {
		mnc = string([]byte{'0' + mncDigits[0], '0' + mncDigits[1]})
	} else {
		mnc = string([]byte{'0' + mncDigits[0], '0' + mncDigits[1], '0' + mncDigits[2]})
	}
	return mcc, mnc
}

// decodeBCDDigits decodes BCD-packed digits (low-nibble first). For
// odd-length runs the trailing high-nibble 0xF is treated as a
// padding marker and dropped.
func decodeBCDDigits(b []byte) string {
	out := make([]byte, 0, len(b)*2)
	for _, v := range b {
		out = append(out, '0'+(v&0x0f))
		hi := v >> 4
		if hi == 0xf {
			continue
		}
		out = append(out, '0'+hi)
	}
	return string(out)
}

// decodeBCDMSIN — same packing as decodeBCDDigits but the trailing
// 0xF (if any) is a half-digit pad indicator.
func decodeBCDMSIN(b []byte) string { return decodeBCDDigits(b) }

// truncSHA256 computes the spec's HRES* (TS 33.501 §6.1.3.2.0 step 5):
// SHA-256(RAND || RES*) truncated to 16 octets.
func truncSHA256(rand, resStar []byte) []byte {
	h := sha256.New()
	_, _ = h.Write(rand)
	_, _ = h.Write(resStar)
	sum := h.Sum(nil)
	if len(sum) < 16 {
		return sum
	}
	return sum[:16]
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func decodeUECtx(body []byte) (*UECtx, error) {
	out, err := Codec{}.Unmarshal(body)
	if err != nil {
		return nil, err
	}
	u, ok := out.(*UECtx)
	if !ok {
		return nil, fmt.Errorf("gmm: unmarshal returned %T", out)
	}
	return u, nil
}

// selectNgKSI picks the ngKSI for a new native 5G NAS security
// context (TS 24.501 §5.4.1.2.1): the next value after the one last
// used on this record, skipping the ngKSI the UE reported as in use.
// Values 0..6 only — 7 means "no key available".
func selectNgKSI(ueKSI, lastKSI uint8) uint8 {
	for k := uint8(0); k < 7; k++ {
		cand := (lastKSI + 1 + k) % 7
		if cand != (ueKSI & 7) {
			return cand
		}
	}
	return 0
}

// ngKSIOr reads FieldNgKSI from event data, falling back to def when
// the event carries none (transitions that do not re-select it).
func ngKSIOr(m map[string]any, def uint8) uint8 {
	if _, ok := m[FieldNgKSI]; ok {
		return getU8(m, FieldNgKSI)
	}
	return def
}

func getU8(m map[string]any, k string) uint8 {
	if v, ok := m[k]; ok {
		switch x := v.(type) {
		case uint8:
			return x
		case int:
			return uint8(x)
		case int64:
			return uint8(x)
		}
	}
	return 0
}
func getI64(m map[string]any, k string) int64 {
	if v, ok := m[k]; ok {
		switch x := v.(type) {
		case int64:
			return x
		case int:
			return int64(x)
		case uint64:
			return int64(x)
		}
	}
	return 0
}
func getStr(m map[string]any, k string) string {
	if v, ok := m[k]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
func getBytes(m map[string]any, k string) []byte {
	if v, ok := m[k]; ok {
		if b, ok := v.([]byte); ok {
			return append([]byte(nil), b...)
		}
	}
	return nil
}
func getBool(m map[string]any, k string) bool {
	if v, ok := m[k]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}
func getSnssais(m map[string]any, k string) []NssfSnssai {
	if v, ok := m[k]; ok {
		if s, ok := v.([]NssfSnssai); ok {
			return append([]NssfSnssai(nil), s...)
		}
	}
	return nil
}
