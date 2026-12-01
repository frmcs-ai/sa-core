// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/subscription"
	nasrt "github.com/makemytechnology/nasgen/pkg/runtime"

	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// jsonMarshalImpl is the actual json.Marshal call, isolated so the
// helper above can be intercepted in tests.
func jsonMarshalImpl(v any) ([]byte, error) { return json.Marshal(v) }

// T3550Duration is the Registration Accept retransmit timer
// (TS 24.501 §10.2). 6 seconds matches T3560 / T3522.
const T3550Duration = timers.T3550

// TimerT3550 is the timer ID for the Registration Accept retransmit
// timer.
const TimerT3550 = "T3550"

// selectNASAlgorithms applies the operator's ordered policy to the UE's
// complete TS 24.501 §9.11.3.54 capability value. Contents octet 1 is
// 5G-EA0..7 and octet 2 is 5G-IA0..7, MSB first. Integrity NIA0 is not
// accepted by this normal-registration path (TS 24.501 §5.4.2.3 limits
// null integrity to exceptional/emergency cases).
func selectNASAlgorithms(ueCapability, integrityPreference, cipheringPreference []uint8) (uint8, uint8, error) {
	if len(ueCapability) < 2 {
		return 0, 0, errors.New("UE Security Capability is absent or shorter than two content octets")
	}
	if len(integrityPreference) == 0 || len(cipheringPreference) == 0 {
		return 0, 0, errors.New("operator NAS security algorithm preference is empty")
	}
	selectSupported := func(bitmap byte, preference []uint8, allowNull bool) (uint8, bool) {
		for _, id := range preference {
			if id > 7 || (id == 0 && !allowNull) {
				continue
			}
			// NEA0 support is mandatory and is represented as a capability
			// bit in NAS; require the reported bit as well so the stored and
			// selected context remain auditable from one source.
			if bitmap&(0x80>>id) != 0 {
				return id, true
			}
		}
		return 0, false
	}
	intAlg, ok := selectSupported(ueCapability[1], integrityPreference, false)
	if !ok {
		return 0, 0, errors.New("no configured non-null integrity algorithm is supported by the UE")
	}
	encAlg, ok := selectSupported(ueCapability[0], cipheringPreference, true)
	if !ok {
		return 0, 0, errors.New("no configured ciphering algorithm is supported by the UE")
	}
	return intAlg, encAlg, nil
}

// DispatchAuthCompleteFollowUp is invoked by the auth-flow code
// IMMEDIATELY after AUTH-COMPLETE has been persisted. It derives the
// NAS keys, builds + wraps the Sec Mode Command, and transitions the
// UE to SEC-MODE-PENDING.
//
// Slice 2c moved this step OUT of DispatchAuthenticationResponse —
// the AMF needs to release the per-entity lock between AUTH-COMPLETE
// and SMC so the key derivation + NAS wrapping (CPU-bound) doesn't
// block other UEs registering on the same pod.
func (d *Dispatcher) DispatchAuthCompleteFollowUp(ctx context.Context, amfUeNgapID int64) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	// Pre-build under no lock: load UE ctx, derive NAS keys, build
	// SMC, wrap it.
	rec, err := d.cfg.State.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return nil, fmt.Errorf("gmm: decode UE ctx: %w", err)
	}
	if u.State != UEStateAuthComplete {
		return nil, fmt.Errorf("gmm: UE state=%s, want AUTH-COMPLETE", u.State)
	}
	if len(u.KAMF) != 32 {
		return nil, fmt.Errorf("gmm: KAMF missing")
	}

	// Local TS 23.502 V19.7.0 registration subscription-data handling and
	// TS 29.503 clause 5.2.2.2.3 require the AMF to obtain the UE's Access
	// and Mobility Subscription Data.  The NSSF request must use those
	// subscribed S-NSSAIs; copying the UE's request or an AMF default into
	// SubscribedNssai would authorize data that UDM/UDR never supplied.
	if d.cfg.Nudm == nil {
		return nil, fmt.Errorf("gmm: Nudm_SDM client is required for registration subscription data")
	}
	amData, err := d.cfg.Nudm.GetAccessAndMobilitySubscriptionData(ctx, u.SUPI)
	if err != nil {
		return nil, fmt.Errorf("gmm: retrieve Access and Mobility Subscription Data: %w", err)
	}
	if amData.UEAMBRUplinkBPS == 0 || amData.UEAMBRDownlinkBPS == 0 {
		return nil, fmt.Errorf("gmm: subscribed UE-AMBR contains a zero direction")
	}
	if d.cfg.Nssf == nil {
		return nil, fmt.Errorf("gmm: Nnssf_NSSelection client is required for registration slice selection")
	}
	allowedJSON, err := d.queryNssfForUE(ctx, u, amData)
	if err != nil {
		// Do not send an SMC followed by a Registration Accept derived from
		// requested or default data after selection fails. TS 24.501
		// clause 8.2.7.5 permits Allowed NSSAI only after AMF authorization.
		return nil, fmt.Errorf("gmm: select Allowed NSSAI: %w", err)
	}
	ueAmbrUL, ueAmbrDL := amData.UEAMBRUplinkBPS, amData.UEAMBRDownlinkBPS

	intAlg, encAlg, err := selectNASAlgorithms(
		u.UESecurityCapability,
		d.cfg.NASIntegrityAlgorithmPreference,
		d.cfg.NASCipheringAlgorithmPreference,
	)
	if err != nil {
		return nil, fmt.Errorf("gmm: select NAS security algorithms: %w", err)
	}
	knasInt, knasEnc, err := DeriveNASKeys(u.KAMF, intAlg, encAlg)
	if err != nil {
		return nil, fmt.Errorf("gmm: derive NAS keys: %w", err)
	}

	ngKSI := u.NgKSI // the KSI the challenge was issued under
	// TS 24.501 §5.4.2.3: replay the latest UE Security Capability
	// exactly. The UE rejects altered values with cause #23.
	smcPlain, err := buildSecurityModeCommand(intAlg, encAlg, ngKSI, u.UESecurityCapability)
	if err != nil {
		return nil, fmt.Errorf("gmm: build Security Mode Command: %w", err)
	}
	sec := &SecurityContext{
		KNASint:  knasInt,
		KNASenc:  knasEnc,
		IntAlgID: intAlg,
		EncAlgID: encAlg,
		DLCount:  0, // SMC uses DL count 0 per TS 33.501 §6.4.3.1
	}
	smcWire, err := WrapDownlinkSecure(sec, SHTIntegrityNewContext, smcPlain)
	if err != nil {
		return nil, fmt.Errorf("gmm: wrap SMC: %w", err)
	}

	// Persist SEC-MODE-PENDING + the freshly-derived security
	// context. DLCount advances to 1 — SMC consumed count=0.
	// allowedNssaiJSON is the (possibly empty) NSSF result; carried
	// into UECtx so Registration Accept can echo the allowed slice
	// set back to the UE.
	ev := fsm.Event{
		Type: internalEventTransitionSecModePending,
		Data: map[string]any{
			"intAlgId":         intAlg,
			"encAlgId":         encAlg,
			"knasInt":          knasInt,
			"knasEnc":          knasEnc,
			"dlCount":          uint32(1),
			"allowedNssaiJSON": allowedJSON,
			"ueAmbrUL":         ueAmbrUL,
			"ueAmbrDL":         ueAmbrDL,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist SEC-MODE-PENDING: %w", err)
	}
	return &Outcome{
		Kind:        OutcomeSecModeCommand,
		AMFUENGAPID: amfUeNgapID,
		RANUENGAPID: u.RANUENGAPID,
		NASPDU:      smcWire,
	}, nil
}

// DispatchSecModeComplete validates an incoming SMComplete (SHT=4)
// under the freshly-derived security context, then sends a
// Registration Accept (SHT=2, ciphered+integrity) carrying a
// freshly-allocated 5G-GUTI, transitioning UE to
// REGISTRATION-ACCEPT-SENT.
func (d *Dispatcher) DispatchSecModeComplete(ctx context.Context, amfUeNgapID, ranUeNgapID int64, securePDU []byte) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	rec, err := d.cfg.State.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return nil, fmt.Errorf("gmm: decode UE ctx: %w", err)
	}
	if u.State != UEStateSecModePending {
		return nil, fmt.Errorf("gmm: UE state=%s, want SEC-MODE-PENDING", u.State)
	}
	sec := &SecurityContext{
		KNASint:  u.KNASint,
		KNASenc:  u.KNASenc,
		IntAlgID: u.IntAlgID,
		EncAlgID: u.EncAlgID,
		ULCount:  u.ULCount,
		DLCount:  u.DLCount,
	}
	plain, err := UnwrapUplinkSecure(sec, securePDU)
	if err != nil {
		return nil, fmt.Errorf("gmm: unwrap SMComplete: %w", err)
	}
	if len(plain) < 3 || plain[0] != 0x7e || plain[2] != 0x5e /* msg type 94 */ {
		return nil, fmt.Errorf("gmm: inner is not SecurityModeComplete (% x)", plain[:min3(len(plain), 6)])
	}
	if sec.ULCount == 0 {
		return nil, errors.New("gmm: SMComplete UL NAS COUNT overflowed")
	}
	// TS 33.501 §6.8.1.2.2 and Annex A.9: after a NAS SMC, the
	// initial K_gNB is derived from K_AMF and the UL NAS COUNT used by
	// the most recent Security Mode Complete. UnwrapUplinkSecure stores
	// the next expected count, hence the just-verified SMC count is -1.
	smcULCount := sec.ULCount - 1
	kgnb, err := mmt_crypto.ConvA9(u.KAMF, smcULCount, 0x01 /* 3GPP access */)
	if err != nil {
		return nil, fmt.Errorf("gmm: derive K_gNB from SMComplete UL NAS COUNT %d: %w", smcULCount, err)
	}
	allowed := candidateSnssais(u)
	if len(allowed) == 0 {
		return nil, fmt.Errorf("gmm: persisted NSSF result has no authorized S-NSSAI")
	}

	// NSAC — report a registered-UE INCREASE per candidate S-NSSAI
	// before committing to Registration Accept (TS 23.501 §5.15.11:
	// the AMF triggers number-of-UEs admission during registration).
	// A transport failure is tolerated (same availability posture as
	// the NSSF query above); an explicit MAX_NBR_UE_REACHED on every
	// candidate slice rejects the registration with 5GMM cause #62
	// "No network slices available" (TS 24.501 §9.11.3.2).
	if d.cfg.Nsacf != nil && u.SUPI != "" {
		rejected, nsacErr := d.cfg.Nsacf.UpdateNumOfUEs(ctx, u.SUPI, allowed, true)
		switch {
		case nsacErr != nil:
			return nil, fmt.Errorf("gmm: NSACF NumOfUEsUpdate: %w", nsacErr)
		case len(rejected) >= len(allowed):
			return d.reject(ctx, amfUeNgapID, ranUeNgapID, RejectCauseNoNetworkSlices,
				fmt.Errorf("gmm: NSACF rejected all %d authorized S-NSSAIs (MAX_NBR_UE_REACHED)", len(allowed)))
		}
	}

	// Allocate 5G-GUTI 4-byte TMSI portion. PLMN + region/set/pointer
	// come from the AMF identity at encode time.
	tmsi := make([]byte, 4)
	if _, err := rand.Read(tmsi); err != nil {
		return nil, fmt.Errorf("gmm: alloc TMSI: %w", err)
	}

	regAcceptPlain, err := buildRegistrationAccept(
		tmsi,
		d.cfg.GUTIPLMN,
		d.cfg.GUTIRegionID,
		d.cfg.GUTISetID,
		d.cfg.GUTIPointer,
		allowed,
	)
	if err != nil {
		return nil, fmt.Errorf("gmm: build Registration Accept: %w", err)
	}
	regAcceptWire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, regAcceptPlain)
	if err != nil {
		return nil, fmt.Errorf("gmm: wrap RegAccept: %w", err)
	}

	// Persist REGISTRATION-ACCEPT-SENT + advance counters + record GUTI.
	ev := fsm.Event{
		Type: internalEventTransitionRegAcceptSent,
		Data: map[string]any{
			"ulCount":  sec.ULCount, // advanced inside UnwrapUplinkSecure
			"dlCount":  uint32(sec.DLCount + 1),
			"gutiTmsi": tmsi,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist REGISTRATION-ACCEPT-SENT: %w", err)
	}
	return &Outcome{
		Kind:                        OutcomeInitialContextSetup,
		AMFUENGAPID:                 amfUeNgapID,
		RANUENGAPID:                 ranUeNgapID,
		NASPDU:                      regAcceptWire,
		KgNB:                        append([]byte(nil), kgnb...),
		UESecurityCapability:        append([]byte(nil), u.UESecurityCapability...),
		AllowedNSSAI:                append([]NssfSnssai(nil), allowed...),
		UEAggregateMaximumBitRateUL: u.UEAggregateMaximumBitRateUL,
		UEAggregateMaximumBitRateDL: u.UEAggregateMaximumBitRateDL,
	}, nil
}

// DispatchRegistrationComplete validates an incoming Registration
// Complete and transitions UE to REGISTERED. No downlink payload —
// the registration procedure is finished.
func (d *Dispatcher) DispatchRegistrationComplete(ctx context.Context, amfUeNgapID int64, securePDU []byte) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	rec, err := d.cfg.State.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return nil, fmt.Errorf("gmm: decode UE ctx: %w", err)
	}
	if u.State != UEStateRegistrationAcceptSent {
		return nil, fmt.Errorf("gmm: UE state=%s, want REGISTRATION-ACCEPT-SENT", u.State)
	}
	sec := &SecurityContext{
		KNASint:  u.KNASint,
		KNASenc:  u.KNASenc,
		IntAlgID: u.IntAlgID,
		EncAlgID: u.EncAlgID,
		ULCount:  u.ULCount,
		DLCount:  u.DLCount,
	}
	plain, err := UnwrapUplinkSecure(sec, securePDU)
	if err != nil {
		return nil, fmt.Errorf("gmm: unwrap RegComplete: %w", err)
	}
	if len(plain) < 3 || plain[0] != 0x7e || plain[2] != 0x43 /* msg type 67 */ {
		return nil, fmt.Errorf("gmm: inner is not RegistrationComplete (% x)", plain[:min3(len(plain), 6)])
	}
	ev := fsm.Event{
		Type: internalEventTransitionRegistered,
		Data: map[string]any{
			"ulCount": sec.ULCount,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist REGISTERED: %w", err)
	}

	// Nudm_UECM serving-AMF registration (TS 29.503 §5.3.2.2.2,
	// TS 23.502 §4.2.2.2.2 step 14) — after the UE is REGISTERED.
	// Best-effort, same availability posture as the NSACF report
	// above: a UDM outage must not undo a completed registration; the
	// next (re-)registration repeats the PUT. The SUPI index is
	// published first so the UDM's DeregistrationNotification callback
	// can resolve this UE by SUPI alone (Nudm-wired deployments only —
	// legacy deployments keep the index writes they had).
	if d.cfg.Nudm != nil && u.SUPI != "" {
		if err := WriteSUPIIndex(ctx, d.cfg.State, u.SUPI, UEIndex{
			AMFUENGAPID: amfUeNgapID, RANUENGAPID: u.RANUENGAPID,
			GNBGlobalIDHex: u.GNBGlobalIDHex,
		}); err != nil {
			slog.Default().Warn("gmm: registration — SUPI index write failed (continuing)",
				"supi", u.SUPI, "err", err)
		}
		if err := d.cfg.Nudm.RegisterServingAMF(ctx, u.SUPI, amfUeNgapID); err != nil {
			slog.Default().Warn("gmm: Nudm_UECM registration failed; UE stays REGISTERED",
				"supi", u.SUPI, "err", err)
		}
	}
	// Publish the 5G-TMSI→UE index so a later SERVICE REQUEST arriving
	// in an InitialUEMessage (CM-IDLE UE answering a page, TS 24.501
	// §5.6.1.2) can be resolved by its 5G-S-TMSI alone — best-effort,
	// same availability posture as the SUPI index above.
	if len(u.GUTITMSI) == 4 {
		if err := WriteTMSIIndex(ctx, d.cfg.State, fmt.Sprintf("%x", u.GUTITMSI), UEIndex{
			AMFUENGAPID: amfUeNgapID, RANUENGAPID: u.RANUENGAPID,
		}); err != nil {
			slog.Default().Warn("gmm: registration — TMSI index write failed (continuing)",
				"amfUeNgapId", amfUeNgapID, "err", err)
		}
	}
	return &Outcome{Kind: OutcomeNone, AMFUENGAPID: amfUeNgapID, RANUENGAPID: u.RANUENGAPID}, nil
}

// DispatchServiceRequestInitial routes a SERVICE REQUEST that arrived
// inside an InitialUEMessage (TS 38.413 §8.6.1 — a CM-IDLE UE
// re-establishing the N1 connection, typically in answer to paging;
// TS 24.501 §5.6.1.2). The InitialUEMessage carries no AMF-UE-NGAP-ID,
// so the UE is resolved from the 5G-S-TMSI's 4-byte 5G-TMSI via the
// UDSF index (validated against the authoritative UECtx), then the
// integrity check + Service Accept + UP re-activation run through the
// existing DispatchServiceRequest under the stored security context
// (§5.6.1 validation: a bad NAS-MAC fails UnwrapUplinkSecure and the
// message is discarded). newRanUeNgapID is the fresh RRC connection's
// RAN-side identity, which replaces the stale pre-idle binding.
func (d *Dispatcher) DispatchServiceRequestInitial(ctx context.Context, tmsiHex string, newRanUeNgapID int64, securePDU []byte) (*Outcome, error) {
	if tmsiHex == "" {
		return nil, errors.New("gmm: 5G-TMSI is empty")
	}
	t0 := time.Now()
	u, err := ResolveUEByTMSI(ctx, d.cfg.State, tmsiHex)
	if err != nil {
		// The one failure DispatchServiceRequest cannot observe for
		// itself: a TMSI the index does not resolve. Everything after
		// this is measured inside DispatchServiceRequest.
		d.obsServiceRequest(t0, "resolve")
		return nil, fmt.Errorf("gmm: resolve 5G-TMSI %s: %w", tmsiHex, err)
	}
	return d.DispatchServiceRequest(ctx, u.AMFUENGAPID, newRanUeNgapID, securePDU)
}

// DispatchServiceRequest validates an incoming Service Request from
// a UE in REGISTERED state and emits a NAS Service Accept. This is
// the procedure the Phase 3 north-star test exercises: the UE's NAS
// message arrives at a peer AMF after the original pod died, and
// the peer serves it from UDSF context with no re-authentication.
func (d *Dispatcher) DispatchServiceRequest(ctx context.Context, amfUeNgapID, ranUeNgapID int64, securePDU []byte) (*Outcome, error) {
	// TS 28.552 §5.2.6 MM.ServiceReqNbr — measured here, at the single
	// entry every path shares (TMSI-resolved initial, uplink-NAS, and
	// the cross-pod forward), so no path can succeed or fail uncounted.
	// The cause names the failing STEP; per-UE detail stays in the
	// wrapped error.
	t0 := time.Now()
	out, err := d.dispatchServiceRequest(ctx, amfUeNgapID, ranUeNgapID, securePDU)
	d.obsServiceRequest(t0, serviceRequestCause(err))
	return out, err
}

// serviceRequestCause maps a dispatchServiceRequest error onto the
// bounded serviceRequestCauses label set. It matches on message
// fragments THIS package writes two screens below — coarse by design.
func serviceRequestCause(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "load UE ctx"), strings.Contains(msg, "decode UE ctx"):
		return "load-ctx"
	case strings.Contains(msg, "UE state="):
		return "state"
	case strings.Contains(msg, "unwrap ServiceRequest"), strings.Contains(msg, "inner is not ServiceRequest"):
		return "security"
	case strings.Contains(msg, "persist advance counters"):
		return "persist"
	default:
		return "internal"
	}
}

func (d *Dispatcher) dispatchServiceRequest(ctx context.Context, amfUeNgapID, ranUeNgapID int64, securePDU []byte) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	rec, err := d.cfg.State.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return nil, fmt.Errorf("gmm: decode UE ctx: %w", err)
	}
	if u.State != UEStateRegistered {
		return nil, fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	sec := &SecurityContext{
		KNASint:  u.KNASint,
		KNASenc:  u.KNASenc,
		IntAlgID: u.IntAlgID,
		EncAlgID: u.EncAlgID,
		ULCount:  u.ULCount,
		DLCount:  u.DLCount,
	}
	plain, err := UnwrapUplinkSecure(sec, securePDU)
	if err != nil {
		return nil, fmt.Errorf("gmm: unwrap ServiceRequest: %w", err)
	}
	if len(plain) < 3 || plain[0] != 0x7e || plain[2] != 0x4c /* msg type 76 */ {
		return nil, fmt.Errorf("gmm: inner is not ServiceRequest (% x)", plain[:min3(len(plain), 6)])
	}

	saPlain, err := buildServiceAccept()
	if err != nil {
		return nil, fmt.Errorf("gmm: build Service Accept: %w", err)
	}
	saWire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, saPlain)
	if err != nil {
		return nil, fmt.Errorf("gmm: wrap ServiceAccept: %w", err)
	}

	ev := fsm.Event{
		Type: internalEventAdvanceCounters,
		Data: map[string]any{
			"ulCount": sec.ULCount,
			"dlCount": uint32(sec.DLCount + 1),
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist advance counters: %w", err)
	}

	// The Service Request re-established the NAS signalling connection
	// — refresh the SUPI index so SBI-side downlinks (SMF N1N2) target
	// the fresh RAN-UE-NGAP-ID, then ask the SMF to re-activate the
	// user plane of the UE's PDU sessions (TS 23.502 §4.2.3.2 step 4:
	// Nsmf_PDUSession_UpdateSMContext with upCnxState=ACTIVATING). The
	// SMF answers by re-pushing the PDU Session Resource Setup Request
	// via N1N2 — deliverable now that the connection is back — and
	// no-ops for sessions whose UP was never deactivated.
	if u.SUPI != "" {
		if err := WriteSUPIIndex(ctx, d.cfg.State, u.SUPI, UEIndex{
			AMFUENGAPID: amfUeNgapID, RANUENGAPID: ranUeNgapID,
			GNBGlobalIDHex: u.GNBGlobalIDHex,
		}); err != nil {
			slog.Default().Warn("gmm: service request — SUPI index refresh failed (continuing)",
				"supi", u.SUPI, "err", err)
		}
	}
	d.reactivateSMContexts(ctx, u)

	return &Outcome{
		Kind:        OutcomeDownlinkSecure,
		AMFUENGAPID: amfUeNgapID,
		RANUENGAPID: ranUeNgapID,
		NASPDU:      saWire,
		// Procedures queued while the UE was CM-IDLE (page-then-send,
		// TS 24.501 §5.4.4.1) drain after the Service Accept send.
		DrainPending: len(u.PendingProcs) > 0,
	}, nil
}

// reactivateSMContexts drives the per-session UP re-activation of
// TS 23.502 §4.2.3.2 step 4 toward the SMF. Best-effort per session,
// same posture as deactivateSMContexts.
func (d *Dispatcher) reactivateSMContexts(ctx context.Context, u *UECtx) {
	if d.cfg.Nsmf == nil || len(u.PDUSessions) == 0 {
		return
	}
	log := slog.Default()
	for _, s := range u.PDUSessions {
		if s.SmContextRef == "" {
			continue
		}
		if err := d.cfg.Nsmf.UpdateSMContextUpCnx(ctx, s.SmContextRef, "ACTIVATING"); err != nil {
			log.Warn("gmm: service request — SMF UP re-activation failed (continuing)",
				"amfUeNgapId", u.AMFUENGAPID, "pduSessionId", s.PDUSessionID, "err", err)
			continue
		}
		log.Info("gmm: service request — PDU session UP re-activation requested at SMF",
			"amfUeNgapId", u.AMFUENGAPID, "pduSessionId", s.PDUSessionID,
			"smContextRef", s.SmContextRef)
	}
}

// DispatchN2SetupResponse forwards a gNB's PDU Session Resource Setup
// Response Transfer (TS 38.413 §9.3.4.2) to the SMF's modify surface
// (TS 29.502 §5.2.2.3, n2SmInfoType=PDU_RES_SETUP_RSP) — the SMF
// installs the gNB DL tunnel on the UPF and flips the session to
// ACTIVATED. This closes both the establishment loop and the Service
// Request UP re-activation loop (TS 23.502 §4.2.3.2 step 12).
func (d *Dispatcher) DispatchN2SetupResponse(ctx context.Context, amfUeNgapID int64, pduSessionID int, transfer []byte) error {
	if amfUeNgapID == 0 {
		return errors.New("gmm: amfUeNgapID is zero")
	}
	if d.cfg.Nsmf == nil {
		return errors.New("gmm: N2 setup response received but Nsmf not wired")
	}
	if len(transfer) == 0 {
		return errors.New("gmm: empty setup response transfer")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	ref := u.SMContextRef(pduSessionID)
	if ref == "" {
		return fmt.Errorf("gmm: no SM context ref for PDU session %d", pduSessionID)
	}
	if err := d.cfg.Nsmf.UpdateSMContextN2(ctx, ref, transfer); err != nil {
		return fmt.Errorf("gmm: SMF UpdateSMContext (setup response): %w", err)
	}
	slog.Default().Info("gmm: N2 setup response forwarded to SMF",
		"amfUeNgapId", amfUeNgapID, "pduSessionId", pduSessionID, "smContextRef", ref)
	return nil
}

// DispatchN2ModifyResponse forwards one PDU session's outcome of a
// gNB's PDU SESSION RESOURCE MODIFY RESPONSE (TS 38.413 §9.2.1.6) to
// the SMF's modify surface (TS 29.502 §5.2.2.3): the §9.3.4.4 Modify
// Response Transfer as n2SmInfoType=PDU_RES_MOD_RSP, or — for a
// session in the PDU Session Resource Failed to Modify List — the
// §9.3.4.17 Unsuccessful Transfer as PDU_RES_MOD_FAIL. Transparent
// relay per TS 38.413 §8.2.3.2; the SMF folds the per-flow outcome
// into its persisted flow state.
func (d *Dispatcher) DispatchN2ModifyResponse(ctx context.Context, amfUeNgapID int64, pduSessionID int, transfer []byte, failed bool) error {
	if amfUeNgapID == 0 {
		return errors.New("gmm: amfUeNgapID is zero")
	}
	if d.cfg.Nsmf == nil {
		return errors.New("gmm: N2 modify response received but Nsmf not wired")
	}
	if len(transfer) == 0 {
		return errors.New("gmm: empty modify response transfer")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	ref := u.SMContextRef(pduSessionID)
	if ref == "" {
		return fmt.Errorf("gmm: no SM context ref for PDU session %d", pduSessionID)
	}
	if err := d.cfg.Nsmf.UpdateSMContextN2Modify(ctx, ref, transfer, failed); err != nil {
		return fmt.Errorf("gmm: SMF UpdateSMContext (modify response): %w", err)
	}
	slog.Default().Info("gmm: N2 modify response forwarded to SMF",
		"amfUeNgapId", amfUeNgapID, "pduSessionId", pduSessionID,
		"smContextRef", ref, "failed", failed)
	return nil
}

// candidateSnssais returns only the NSSF-authorized S-NSSAIs persisted at
// AUTH-COMPLETE.  Local TS 24.501 V19.6.2 clause 8.2.7.5 makes Allowed NSSAI
// conditional on AMF authorization; Requested NSSAI and an in-code default
// are therefore not substitutes for a missing or malformed NSSF result.
func candidateSnssais(u *UECtx) []NssfSnssai {
	if u.AllowedNssaiJSON != "" {
		var ai NssfAuthorizedSliceInfo
		if err := json.Unmarshal([]byte(u.AllowedNssaiJSON), &ai); err == nil {
			var out []NssfSnssai
			for _, an := range ai.AllowedNssaiList {
				if an.AccessType != "3GPP_ACCESS" {
					continue
				}
				for _, s := range an.AllowedSnssaiList {
					if !validNssfSNSSAI(s.AllowedSnssai) || nssfContains(out, s.AllowedSnssai) {
						return nil
					}
					out = append(out, s.AllowedSnssai)
					if len(out) > 8 {
						return nil
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

// queryNssfForUE issues an NSSF NSSelectionGet for this UE's TAI
// (taken from GnbContext stored when NG Setup ran) and returns the
// AuthorizedNetworkSliceInfo serialised to JSON for persistence.
//
// Requested NSSAI comes from the decoded REGISTRATION REQUEST
// (TS 24.501 clause 9.11.3.37). SubscribedNssai and its default flags come
// exclusively from the Nudm_SDM am-data record provisioned through UDR.
func (d *Dispatcher) queryNssfForUE(ctx context.Context, u *UECtx, amData subscription.AccessAndMobilityData) (string, error) {
	// Nnssf_NSSelection uses the UE's current TAI.  The Registration Request
	// path persisted the exact UserLocationInformationNR values from NGAP;
	// an AMF identity or a lab TAC is not a substitute (local TS 29.531
	// NSSelectionGet `tai` input and TS 38.413 clause 9.3.3.11).
	if len(u.TAIPLMN) != 3 || len(u.TAC) != 3 {
		return "", fmt.Errorf("current TAI is incomplete: plmnLen=%d tacLen=%d", len(u.TAIPLMN), len(u.TAC))
	}
	mcc, mnc := bcdPLMN(u.TAIPLMN)
	if mcc == "" || mnc == "" {
		return "", fmt.Errorf("current TAI PLMN is invalid")
	}
	tac := hex.EncodeToString(u.TAC)

	var tai NssfTai
	tai.PlmnId.Mcc = mcc
	tai.PlmnId.Mnc = mnc
	tai.Tac = tac

	subscribed := make([]NssfSubscribedSnssai, 0, len(amData.SingleSNSSAIs))
	for _, sn := range amData.SingleSNSSAIs {
		n := NssfSnssai{SST: sn.SST, SD: sn.SD}
		subscribed = append(subscribed, NssfSubscribedSnssai{
			SubscribedSnssai:  n,
			DefaultIndication: subscriptionContains(amData.DefaultSNSSAIs, sn),
		})
	}
	if len(subscribed) == 0 {
		return "", fmt.Errorf("subscription has no single S-NSSAI")
	}
	requested := append([]NssfSnssai(nil), u.RequestedNssai...)
	if len(requested) == 0 {
		if len(amData.DefaultSNSSAIs) == 0 {
			return "", fmt.Errorf("Registration Request omitted Requested NSSAI and subscription has no default S-NSSAI")
		}
		for _, sn := range amData.DefaultSNSSAIs {
			requested = append(requested, NssfSnssai{SST: sn.SST, SD: sn.SD})
		}
	}
	info := NssfSliceInfo{
		RequestedNssai:  requested,
		SubscribedNssai: subscribed,
	}
	// Nnssf_NSSelection identifies the requesting AMF by its configured NF
	// instance ID; a nil or per-UE synthetic UUID is not a valid NF identity.
	if d.cfg.NFInstanceID == uuid.Nil {
		return "", fmt.Errorf("AMF NF instance ID is not configured")
	}
	resp, err := d.cfg.Nssf.Select(ctx, "AMF", d.cfg.NFInstanceID, tai, info)
	if err != nil {
		return "", err
	}
	if resp == nil {
		return "", fmt.Errorf("NSSF returned no AuthorizedNetworkSliceInfo")
	}
	authorized := 0
	var seen []NssfSnssai
	for _, access := range resp.AllowedNssaiList {
		if access.AccessType != "3GPP_ACCESS" {
			continue
		}
		for _, item := range access.AllowedSnssaiList {
			if !validNssfSNSSAI(item.AllowedSnssai) {
				return "", fmt.Errorf("NSSF returned malformed S-NSSAI sst=%d sd=%q", item.AllowedSnssai.SST, item.AllowedSnssai.SD)
			}
			if !nssfSubscriptionContains(amData.SingleSNSSAIs, item.AllowedSnssai) {
				return "", fmt.Errorf("NSSF authorized unsubscribed S-NSSAI sst=%d sd=%q", item.AllowedSnssai.SST, item.AllowedSnssai.SD)
			}
			if nssfContains(seen, item.AllowedSnssai) {
				return "", fmt.Errorf("NSSF returned duplicate S-NSSAI sst=%d sd=%q", item.AllowedSnssai.SST, item.AllowedSnssai.SD)
			}
			seen = append(seen, item.AllowedSnssai)
			authorized++
		}
	}
	if authorized == 0 {
		return "", fmt.Errorf("NSSF returned no 3GPP-access Allowed NSSAI")
	}
	if authorized > 8 {
		return "", fmt.Errorf("NSSF returned %d S-NSSAIs; NAS Allowed NSSAI permits at most 8", authorized)
	}
	blob, err := jsonMarshal(resp)
	if err != nil {
		return "", err
	}
	return string(blob), nil
}

func subscriptionContains(list []subscription.SNSSAI, want subscription.SNSSAI) bool {
	for _, got := range list {
		if got.SST == want.SST && strings.EqualFold(got.SD, want.SD) {
			return true
		}
	}
	return false
}

func nssfSubscriptionContains(list []subscription.SNSSAI, want NssfSnssai) bool {
	return subscriptionContains(list, subscription.SNSSAI{SST: want.SST, SD: want.SD})
}

func nssfContains(list []NssfSnssai, want NssfSnssai) bool {
	for _, got := range list {
		if got.SST == want.SST && strings.EqualFold(got.SD, want.SD) {
			return true
		}
	}
	return false
}

func validNssfSNSSAI(sn NssfSnssai) bool {
	if sn.SST < 0 || sn.SST > 255 {
		return false
	}
	if sn.SD == "" {
		return true
	}
	raw, err := hex.DecodeString(sn.SD)
	return err == nil && len(raw) == 3 && !strings.EqualFold(sn.SD, "ffffff")
}

// jsonMarshal is a tiny wrapper that avoids a top-level encoding/json
// import (already in the package via codec.go callers — explicit
// here for grep-ability).
func jsonMarshal(v any) ([]byte, error) {
	return jsonMarshalImpl(v)
}

// bcdPLMN decodes a 3-octet BCD PLMN identity into (mcc, mnc)
// decimal strings (TS 24.008 §10.5.1.3). Duplicates the helper in
// nf/amf/app.go so this package stays self-contained.
func bcdPLMN(b []byte) (mcc, mnc string) {
	if len(b) != 3 {
		return "", ""
	}
	mccD := []byte{b[0] & 0x0f, b[0] >> 4, b[1] & 0x0f}
	mnc3 := b[1] >> 4
	mncD := []byte{b[2] & 0x0f, b[2] >> 4, mnc3}
	if mccD[0] > 9 || mccD[1] > 9 || mccD[2] > 9 ||
		mncD[0] > 9 || mncD[1] > 9 || (mncD[2] > 9 && mncD[2] != 0xf) {
		return "", ""
	}
	mcc = string([]byte{'0' + mccD[0], '0' + mccD[1], '0' + mccD[2]})
	if mncD[2] == 0xf {
		mnc = string([]byte{'0' + mncD[0], '0' + mncD[1]})
	} else {
		mnc = string([]byte{'0' + mncD[0], '0' + mncD[1], '0' + mncD[2]})
	}
	return mcc, mnc
}

// --- NAS payload builders (TS 24.501 §8.2.*) ---

// buildSecurityModeCommand renders TS 24.501 §8.2.25 Table 8.2.25.1.1
// via the generated codec (codecs/gen/nas). The message carries, in
// order:
//
//	Selected NAS security algorithms (§9.11.3.34): high nibble = ciphering,
//	  low nibble = integrity
//	ngKSI (§9.11.3.32) with the spare half octet = 0
//	Replayed UE security capabilities (§9.11.3.48A, format LV)
//
// The generated encoder emits the EPD (0x7E), plain security-header
// octet, and message type (93) itself; the wire is byte-identical to
// the former hand-assembled octet stream.
func buildSecurityModeCommand(intAlg, encAlg, ngKSI uint8, replayedUESecCap []byte) ([]byte, error) {
	ngKSIIE := nas.NASKeySetIdentifier{}
	ngKSIIE.Decode(ngKSI & 0x0F)
	spareIE := nas.NASKeySetIdentifier{}
	spareIE.Decode(0)
	msg := &nas.SecurityModeCommand{
		SelectedNASSecurityAlgorithms: nas.NASSecurityAlgorithms{
			IntegrityAlgorithm: intAlg & 0x0F,
			CipheringAlgorithm: encAlg & 0x0F,
		},
		NgKSI: ngKSIIE,
		Spare: spareIE,
		ReplayedUESecurityCapabilities: nas.ReplayedUESecurityCapabilities{
			Value: append([]byte(nil), replayedUESecCap...),
		},
	}
	return msg.Encode()
}

// buildRegistrationAccept renders local TS 24.501 V19.6.2 §8.2.7 via
// the generated codec (codecs/gen/nas). Section 4.6.2.1 requires the
// AMF to provide the UE with the Allowed NSSAI after it verifies that
// the Requested NSSAI is permitted. The Allowed NSSAI is therefore
// emitted from the persisted NSSF result (or the explicitly defined
// requested/subscribed fallback), rather than being omitted as an
// interoperability shortcut. The message carries, in order:
//
//	5GS registration result — mandatory, format LV (table 8.2.7.1.1):
//	  a length octet (0x01) followed by the value octet (§9.11.3.6;
//	  0x01 = 3GPP access). The codec's EncodeLV writes the length so no
//	  IE can shift by a missing length octet.
//	5G-GUTI (IEI 0x77) TLV-E — optional mobile-identity assignment
//	  (§9.11.3.4).
//	Allowed NSSAI (IEI 0x15) TLV — §8.2.7 table 8.2.7.1.1 and §9.11.3.37.
//
// The 5G-GUTI is expressed through the codec's MobileIdentity5GS
// (nasrt.GUTI5G) type — TS 24.501 §9.11.3.4 figure 9.11.3.4.3, the same
// 11-octet encoding the former hand helper produced (type-of-identity =
// GUTI, 3 BCD octets PLMN, 1 octet AMF region, 2 octets AMF set +
// pointer, 4 octets 5G-TMSI).
func buildRegistrationAccept(
	tmsi, plmn []byte,
	regionID byte,
	setID uint16,
	pointer byte,
	allowed []NssfSnssai,
) ([]byte, error) {
	if len(plmn) != 3 {
		return nil, fmt.Errorf("gmm: GUTI PLMN len=%d, want 3", len(plmn))
	}
	if len(tmsi) != 4 {
		return nil, fmt.Errorf("gmm: 5G-TMSI len=%d, want 4", len(tmsi))
	}
	allowedValue, err := EncodeNSSAIValue(allowed)
	if err != nil {
		return nil, err
	}
	mcc, mnc := bcdPLMN(plmn)
	guti := &nasrt.GUTI5G{
		Plmn:        nasrt.PlmnId{MCC: mcc, MNC: mnc},
		AmfRegionId: regionID,
		AmfSetId:    setID,
		AmfPointer:  pointer,
		TMSI5G:      binary.BigEndian.Uint32(tmsi),
	}
	msg := &nas.RegistrationAccept{
		// 5GS registration result value 0x01 (3GPP access, §9.11.3.6);
		// the codec emits it as the mandatory LV.
		RegistrationResult: nas.RegistrationResult5GS{RegistrationResult: 0x01},
		GUTI5G:             guti,
		AllowedNSSAI:       &nas.NSSAI{Value: allowedValue},
	}
	return msg.Encode()
}

// buildGUTIMobileIdentity renders the 11-byte 5G-GUTI mobile-identity
// content (TS 24.501 §9.11.3.4 figure 9.11.3.4.3): type-of-identity =
// GUTI (0x02 in low nibble + 0xF0 prefix), 3 BCD octets PLMN, 1 octet
// AMF region, 2 octets AMF set + pointer, 4 octets 5G-TMSI. Shared by
// Registration Accept and the GUTI-reallocating Configuration Update
// Command.
func buildGUTIMobileIdentity(tmsi, plmn []byte, regionID byte, setID uint16, pointer byte) []byte {
	guti := make([]byte, 0, 11)
	guti = append(guti, 0xF2) // type=GUTI (2) | upper nibble 1111
	guti = append(guti, plmn...)
	guti = append(guti, regionID)
	setHi := byte(setID>>2) & 0xFF
	setLo := byte(setID&0x03)<<6 | (pointer & 0x3F)
	guti = append(guti, setHi, setLo)
	guti = append(guti, tmsi...)
	return guti
}

// buildServiceAccept — TS 24.501 §8.2.16 (simplified) via the generated
// codec (codecs/gen/nas):
//
//	EPD ‖ SHT ‖ MT (SERVICE ACCEPT = 0x4E = 78)
//
// Optional IEs (PDU session status, downlink data status, EAP
// message, ...) are omitted in slice 2c — the test asserts only
// that the AMF acknowledged. Emitting the empty ServiceAccept struct
// keeps the message type sourced from the spec-derived codec
// (nas.MessageTypeServiceAccept = 78): SERVICE ACCEPT per TS 24.501
// Table 9.7 (0x4C Request, 0x4D REJECT, 0x4E ACCEPT). This byte was
// historically wrong in BOTH directions — 0x4E "fixed" to 0x4D on the
// word of a tester whose own demux was inverted, after which the
// spec-generated pycrate codec refused the message because a 3-byte
// 0x4D is a Service REJECT missing its mandatory 5GMM cause (err 96).
// The moral is the standing rule: constants come from the spec table
// or the generated codec, never from a peer implementation that might
// share your mistake.
func buildServiceAccept() ([]byte, error) {
	msg := &nas.ServiceAccept{}
	return msg.Encode()
}

func min3(a, b int) int {
	if a < b {
		return a
	}
	return b
}
