// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nsmf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/subscription"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// NsmfClient is the SMF-facing surface the AMF uses to create SM
// contexts (implemented by nf/amf/internal/nsmf.Client). Declared as
// an interface so tests can substitute a fake and gmm stays
// decoupled from HTTP wiring.
type NsmfClient interface {
	CreateSMContext(ctx context.Context, p nsmf.CreateParams) (*nsmf.CreateResult, error)
	// ReleaseSMContext releases an SM context by ref (TS 29.502
	// §5.2.2.4); idempotent (404 = success).
	ReleaseSMContext(ctx context.Context, smContextRef string) error
	// UpdateSMContextN1 relays an uplink 5GSM message (N1 SM container)
	// the UE sent for an existing PDU session to the SMF's Update SM
	// Context (TS 29.502 §5.2.2.3, n1SmMsg). The AMF is a transparent
	// relay (TS 24.501 §5.4.5.2): it does NOT parse the 5GSM payload —
	// the SMF dispatches by inner message type (MODIFICATION REQUEST /
	// COMPLETE / COMMAND REJECT, RELEASE COMPLETE, AUTHENTICATION
	// COMPLETE).
	UpdateSMContextN1(ctx context.Context, smContextRef string, n1SmMsg []byte) error
	// UpdateSMContextN2 pushes N2 SM information to the SMF (TS 29.502
	// §5.2.2.3) — used after N2 handover to repoint the N3 downlink at
	// the target gNB. n2SmInfo is a PDU Session Resource Setup
	// Response Transfer (TS 38.413 §9.3.4.2), sent as
	// n2SmInfoType=PDU_RES_SETUP_RSP.
	UpdateSMContextN2(ctx context.Context, smContextRef string, n2SmInfo []byte) error
	// UpdateSMContextN2Modify pushes the gNB's PDU Session Resource
	// Modify outcome to the SMF (TS 29.502 §5.2.2.3): the TS 38.413
	// §9.3.4.4 Modify Response Transfer (failed=false,
	// n2SmInfoType=PDU_RES_MOD_RSP) or the §9.3.4.17 Modify
	// Unsuccessful Transfer (failed=true, PDU_RES_MOD_FAIL).
	UpdateSMContextN2Modify(ctx context.Context, smContextRef string, n2SmInfo []byte, failed bool) error
	// UpdateSMContextUpCnx signals a user-plane connection state change
	// (TS 29.502 §5.2.2.3 upCnxState): "DEACTIVATED" on AN Release
	// (TS 23.502 §4.2.6 step 5), "ACTIVATING" on Service Request UP
	// re-activation (TS 23.502 §4.2.3.2 step 4).
	UpdateSMContextUpCnx(ctx context.Context, smContextRef, upCnxState string) error
}

// SmfServingPlmn is the PLMN the AMF reports to the SMF in
// SmContextCreateData.servingNetwork (TS 29.571 PlmnIdNid).
type SmfServingPlmn struct {
	Mcc string
	Mnc string
}

// ulNASTransportMsgType is the 5GMM message type of UL NAS Transport
// (TS 24.501 §8.2.10, message type 0x67).
const ulNASTransportMsgType = 0x67

// Cause5GMMDNNNotSupportedOrSubscribed is TS 24.501 V19.6.2 clause
// 5.4.5.3.2 cause #91. The AMF uses it when SMF selection fails because
// the requested DNN is not supported or subscribed for the selected slice.
const Cause5GMMDNNNotSupportedOrSubscribed uint8 = 91

// DispatchULNASTransport handles a secured UL NAS Transport from a
// REGISTERED UE (TS 24.501 §8.2.10). When it carries an N1 SM
// (5GSM) payload container, the AMF creates an SM context at the SMF
// (TS 23.502 §4.3.2.2.1 steps 3–10). The resulting N1 (Establishment
// Accept) and N2 (PDU Session Resource Setup) come back
// asynchronously via Namf_Communication, so this returns OutcomeNone:
// there is no synchronous NAS downlink.
//
// The already-unwrapped plain NAS is passed in by DispatchSecuredUplink
// (which unwrapped it to route by message type), avoiding a second
// decrypt.
func (d *Dispatcher) DispatchULNASTransport(ctx context.Context, amfUeNgapID, ranUeNgapID int64, u *UECtx, plain []byte) (*Outcome, error) {
	if d.cfg.Nsmf == nil {
		return nil, errors.New("gmm: UL NAS Transport received but Nsmf not wired")
	}
	// Strip the 3-byte 5GMM header (EPD, SHT, message type) and
	// decode the UL NAS Transport body.
	if len(plain) < 3 || plain[0] != 0x7e || plain[2] != ulNASTransportMsgType {
		return nil, fmt.Errorf("gmm: inner is not UL NAS Transport (% x)", plain[:min3(len(plain), 6)])
	}
	var ul nas.ULNASTransport
	if err := ul.Decode(plain[3:]); err != nil {
		return nil, fmt.Errorf("gmm: decode UL NAS Transport: %w", err)
	}
	if ul.PayloadContainerType.Type != nas.PayloadContainerTypeN1SmInformation {
		return nil, fmt.Errorf("gmm: UL NAS Transport payload type %d unsupported (slice 1 handles N1 SM only)",
			ul.PayloadContainerType.Type)
	}
	n1 := ul.PayloadContainer.Value
	if len(n1) == 0 {
		return nil, errors.New("gmm: UL NAS Transport with empty SM payload")
	}
	if ul.PDUSessionID == nil {
		return nil, errors.New("gmm: UL NAS Transport without PDU Session ID")
	}
	pduSessionID := int(ul.PDUSessionID.Value)

	// The 5GSM message type (TS 24.501 §9.1.1: EPD, PDU session ID,
	// PTI, message type) decides the SMF leg. A PDU SESSION
	// ESTABLISHMENT REQUEST creates the SM context; every other uplink
	// 5GSM message belongs to an existing session and is relayed
	// transparently to the SMF's Update SM Context — the AMF does not
	// parse the 5GSM payload (TS 24.501 §5.4.5.2, TS 23.502 §4.3.3.2).
	if len(n1) < 4 || n1[0] != 0x2e {
		return nil, fmt.Errorf("gmm: UL NAS Transport SM payload not a 5GSM message (% x)", n1[:min3(len(n1), 6)])
	}
	if n1[3] != nas.MessageTypePDUSessionEstablishmentRequest {
		return d.relayUplink5GSM(ctx, amfUeNgapID, ranUeNgapID, u, pduSessionID, n1)
	}
	if d.cfg.Nudm == nil {
		return nil, errors.New("gmm: PDU Session Establishment received but Nudm_SDM not wired")
	}

	// The S-NSSAI must be registration-authorized. The DNN must be present
	// in tester-provisioned SMF-selection subscription data for that exact
	// S-NSSAI; when the UE omits DNN, only defaultDnnIndicator selects it
	// (local TS 23.502 V19.6.0 clause 4.3.2.2.1). There is no source default.
	snssai, err := pduSessionSNSSAI(u, ul.SNSSAI)
	if err != nil {
		return nil, fmt.Errorf("gmm: select PDU session S-NSSAI: %w", err)
	}
	smfSelection, err := d.cfg.Nudm.GetSMFSelectionSubscriptionData(ctx, u.SUPI)
	if err != nil {
		return nil, fmt.Errorf("gmm: retrieve SMF-selection subscription data: %w", err)
	}
	selected := subscription.SNSSAI{SST: snssai.Sst}
	if snssai.Sd != nil {
		selected.SD = *snssai.Sd
	}
	requestedDNN := ""
	if ul.DNN != nil {
		requestedDNN = ul.DNN.Value
	}
	dnn, err := smfSelection.SelectDNN(selected, requestedDNN)
	if err != nil {
		// TS 24.501 V19.6.2 clause 5.4.5.3.2 requires the AMF to return
		// the unforwarded 5GSM message, PDU Session ID and cause #91 when
		// SMF selection fails because the requested DNN is not in the
		// UE's subscribed DNN list for this S-NSSAI. Do not call the SMF
		// and do not create session state for this rejected transaction.
		ev := fsm.Event{
			Type: internalEventAdvanceCounters,
			Data: map[string]any{"ulCount": u.ULCount + 1},
		}
		if _, dispatchErr := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); dispatchErr != nil {
			return nil, fmt.Errorf("gmm: advance uplink NAS COUNT after DNN selection failure: %w", dispatchErr)
		}
		wire, secureErr := d.DispatchSecureN1SMCause(ctx, amfUeNgapID, uint8(pduSessionID),
			Cause5GMMDNNNotSupportedOrSubscribed, n1)
		if secureErr != nil {
			return nil, fmt.Errorf("gmm: secure DNN selection failure: %w", secureErr)
		}
		slog.Default().Info("gmm: N1 SM payload not forwarded after DNN selection failure",
			"supi", u.SUPI, "pduSessionId", pduSessionID,
			"cause5gmm", Cause5GMMDNNNotSupportedOrSubscribed, "reason", err.Error())
		return &Outcome{
			Kind: OutcomeDownlinkSecure, AMFUENGAPID: amfUeNgapID,
			RANUENGAPID: ranUeNgapID, NASPDU: wire,
		}, nil
	}

	statusURI := ""
	if d.cfg.SmContextStatusBase != "" {
		statusURI = fmt.Sprintf("%s/namf-comm/v1/sm-context-status/%d/%d",
			d.cfg.SmContextStatusBase, amfUeNgapID, pduSessionID)
	}

	// Publish the SUPI→UE index BEFORE calling the SMF: the SMF pushes
	// the N1/N2 back via Namf_Communication addressed by SUPI, and
	// that callback can race the CreateSMContext return. Writing the
	// index first guarantees the SBI handler can resolve the UE.
	if err := WriteSUPIIndex(ctx, d.cfg.State, u.SUPI, UEIndex{
		AMFUENGAPID: amfUeNgapID, RANUENGAPID: ranUeNgapID,
		GNBGlobalIDHex: u.GNBGlobalIDHex,
	}); err != nil {
		return nil, fmt.Errorf("gmm: publish SUPI index: %w", err)
	}

	res, err := d.cfg.Nsmf.CreateSMContext(ctx, nsmf.CreateParams{
		SUPI:         u.SUPI,
		PDUSessionID: pduSessionID,
		DNN:          dnn,
		SNSSAI:       snssai,
		ServingNfID:  d.cfg.ServingNfID,
		ServingPLMN: common.PlmnIdNid{
			Mcc: d.cfg.ServingPLMN.Mcc,
			Mnc: d.cfg.ServingPLMN.Mnc,
		},
		N1SM:               n1,
		SmContextStatusURI: statusURI,
		// TS 29.502 §6.1.6.2.2 — the SMF selects a UPF using this
		// (TS 23.501 §6.3.3) and has no other way to learn it.
		UELocation: userLocationFor(u),
	})
	if err != nil {
		var createErr *nsmf.CreateError
		if errors.As(err, &createErr) && len(createErr.N1SM) > 0 {
			// TS 29.502 V19.6.0 clause 5.2.2.2.1 returns the SMF's
			// codec-generated N1 SM failure in SmContextCreateError. The AMF
			// owns NAS security and DL NAS TRANSPORT framing (TS 24.501
			// clauses 4.4.4.2 and 5.4.5.1), so advance the consumed uplink
			// COUNT and deliver that exact N1 payload under the next DL COUNT.
			ev := fsm.Event{
				Type: internalEventAdvanceCounters,
				Data: map[string]any{"ulCount": u.ULCount + 1},
			}
			if _, dispatchErr := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); dispatchErr != nil {
				return nil, fmt.Errorf("gmm: advance uplink NAS COUNT after Nsmf create rejection: %w", dispatchErr)
			}
			wire, secureErr := d.DispatchSecureN1SM(ctx, amfUeNgapID, uint8(pduSessionID), createErr.N1SM)
			if secureErr != nil {
				return nil, fmt.Errorf("gmm: secure Nsmf create rejection: %w", secureErr)
			}
			slog.Default().Info("gmm: SM context creation rejected with N1 SM response",
				"supi", u.SUPI, "pduSessionId", pduSessionID,
				"status", createErr.Status, "cause", createErr.Cause)
			return &Outcome{
				Kind: OutcomeDownlinkSecure, AMFUENGAPID: amfUeNgapID,
				RANUENGAPID: ranUeNgapID, NASPDU: wire,
			}, nil
		}
		return nil, fmt.Errorf("gmm: Nsmf CreateSMContext (supi=%s psi=%d): %w", u.SUPI, pduSessionID, err)
	}

	// Record the PDU session on the UE context so a later N1N2
	// delivery (and eventual release) can be correlated, and advance
	// the uplink NAS COUNT that this message consumed.
	ev := fsm.Event{
		Type: internalEventRecordPDUSession,
		Data: map[string]any{
			"pduSessionId": pduSessionID,
			"smContextRef": res.SmContextRef,
			"dnn":          dnn,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist PDU session ref: %w", err)
	}

	slog.Default().Info("gmm: SM context created via SMF",
		"supi", u.SUPI, "pduSessionId", pduSessionID,
		"dnn", dnn, "smContextRef", res.SmContextRef)

	return &Outcome{Kind: OutcomeNone, AMFUENGAPID: amfUeNgapID, RANUENGAPID: ranUeNgapID}, nil
}

// relayUplink5GSM forwards an uplink 5GSM message (N1 SM container)
// for an existing PDU session to the SMF's Update SM Context (TS 29.502
// §5.2.2.3, n1SmMsg), keyed by the smContextRef the AMF stored at
// establishment. The AMF is a transparent relay (TS 24.501 §5.4.5.2):
// this is the path the UE-requested PDU SESSION MODIFICATION REQUEST
// (message type 201, TS 24.501 §6.4.2) travels, as well as the
// MODIFICATION COMPLETE / COMMAND REJECT and RELEASE COMPLETE that
// close network-requested procedures. The N1/N2 that may come back
// (e.g. the SMF's MODIFICATION COMMAND) is delivered asynchronously via
// Namf_Communication, so the return is OutcomeNone — no synchronous
// NAS downlink. The uplink NAS COUNT this message consumed is advanced
// on the UE context.
func (d *Dispatcher) relayUplink5GSM(ctx context.Context, amfUeNgapID, ranUeNgapID int64, u *UECtx, pduSessionID int, n1 []byte) (*Outcome, error) {
	ref := u.SMContextRef(pduSessionID)
	if ref == "" {
		return nil, fmt.Errorf("gmm: uplink 5GSM for unknown PDU session %d (5GSM type %d)", pduSessionID, n1[3])
	}

	if err := d.cfg.Nsmf.UpdateSMContextN1(ctx, ref, n1); err != nil {
		return nil, fmt.Errorf("gmm: Nsmf UpdateSMContext n1SmMsg (supi=%s psi=%d ref=%s): %w",
			u.SUPI, pduSessionID, ref, err)
	}

	// Advance the uplink NAS COUNT this integrity-checked UL NAS
	// Transport consumed (same bookkeeping as the establishment leg's
	// handleRecordPDUSession, which does ULCount+1) and stop paging /
	// reachability supervision.
	ev := fsm.Event{
		Type: internalEventAdvanceCounters,
		Data: map[string]any{"ulCount": u.ULCount + 1},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: advance uplink NAS COUNT: %w", err)
	}

	slog.Default().Info("gmm: uplink 5GSM relayed to SMF",
		"supi", u.SUPI, "pduSessionId", pduSessionID,
		"smContextRef", ref, "gsmType", n1[3])

	return &Outcome{Kind: OutcomeNone, AMFUENGAPID: amfUeNgapID, RANUENGAPID: ranUeNgapID}, nil
}

// handleRecordPDUSession persists a newly-created PDU session on the
// UE context and advances the uplink NAS COUNT the UL NAS Transport
// consumed. Idempotent on (pduSessionId): a retried establishment
// overwrites the ref rather than duplicating.
func (d *Dispatcher) handleRecordPDUSession(u *UECtx, ev fsm.Event) fsm.Action {
	next := *u
	psi := 0
	if v, ok := ev.Data["pduSessionId"].(int); ok {
		psi = v
	}
	ref, _ := ev.Data["smContextRef"].(string)
	dnn, _ := ev.Data["dnn"].(string)

	sessions := make([]PDUSessionRef, 0, len(u.PDUSessions)+1)
	replaced := false
	for _, s := range u.PDUSessions {
		if s.PDUSessionID == psi {
			sessions = append(sessions, PDUSessionRef{PDUSessionID: psi, SmContextRef: ref, DNN: dnn})
			replaced = true
			continue
		}
		sessions = append(sessions, s)
	}
	if !replaced {
		sessions = append(sessions, PDUSessionRef{PDUSessionID: psi, SmContextRef: ref, DNN: dnn})
	}
	next.PDUSessions = sessions
	next.ULCount = u.ULCount + 1
	next.LastEventAt = time.Now().UTC()
	// The UL NAS Transport that triggered this is an
	// integrity-checked uplink — stop paging supervision (TS 24.501
	// §5.6.2.2.1) and the reachability timers (TS 24.501 §5.3.7).
	return fsm.Action{Next: &next, Timers: reachabilityStops(u, &next)}
}

// DispatchN2TransferRecorded persists the establishment-time N2 setup
// transfer (TS 38.413 §9.3.4.1) + S-NSSAI on the UE's PDUSessionRef —
// called by the Namf_Communication layer after the SMF's
// N1N2MessageTransfer was delivered to the gNB. The blob is what an
// N2 handover later replays as the Handover Request Transfer
// (TS 38.413 §9.2.3.4).
func (d *Dispatcher) DispatchN2TransferRecorded(ctx context.Context, amfUeNgapID int64, pduSessionID int, sst uint8, sd, transfer []byte) error {
	if amfUeNgapID == 0 {
		return errors.New("gmm: amfUeNgapID is zero")
	}
	ev := fsm.Event{
		Type: internalEventRecordN2Transfer,
		Data: map[string]any{
			"pduSessionId": pduSessionID,
			"sst":          sst,
			"sd":           sd,
			"transfer":     transfer,
		},
	}
	_, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev)
	return err
}

// handleRecordN2Transfer stores the N2 setup transfer on the matching
// PDUSessionRef. Idempotent — a re-delivered N1N2 overwrites.
func (d *Dispatcher) handleRecordN2Transfer(u *UECtx, ev fsm.Event) fsm.Action {
	psi := 0
	if v, ok := ev.Data["pduSessionId"].(int); ok {
		psi = v
	}
	next := *u
	sessions := append([]PDUSessionRef(nil), u.PDUSessions...)
	found := false
	for i := range sessions {
		if sessions[i].PDUSessionID == psi {
			sessions[i].SST = getU8(ev.Data, "sst")
			sessions[i].SD = getBytes(ev.Data, "sd")
			sessions[i].N2SetupTransfer = getBytes(ev.Data, "transfer")
			found = true
			break
		}
	}
	if !found {
		return fsm.Action{} // stale — session released meanwhile
	}
	next.PDUSessions = sessions
	next.LastEventAt = time.Now().UTC()
	return fsm.Action{Next: &next}
}

// SMContextRef looks up the stored SM context reference for a UE's
// PDU session — used by the Namf_Communication path when correlating
// an SMF-initiated modify/release. Returns "" if unknown.
func (u *UECtx) SMContextRef(pduSessionID int) string {
	for _, s := range u.PDUSessions {
		if s.PDUSessionID == pduSessionID {
			return s.SmContextRef
		}
	}
	return ""
}

// nasSnssaiToCommon converts a NAS S-NSSAI IE to the SBI Snssai.
func nasSnssaiToCommon(s *nas.SNSSAI) *common.Snssai {
	b := s.EncodeBytes()
	if len(b) == 0 {
		return nil
	}
	// TS 24.501 §9.11.2.8: first octet is length; content follows.
	// The generated IE stores the raw content; octet 0 is SST when
	// length==1, or [SST, SD(3)] when length==4. Be defensive.
	out := &common.Snssai{}
	switch len(b) {
	case 1:
		out.Sst = int(b[0])
	case 4:
		out.Sst = int(b[0])
		sd := fmt.Sprintf("%02x%02x%02x", b[1], b[2], b[3])
		out.Sd = &sd
	default:
		return nil
	}
	return out
}

// pduSessionSNSSAI selects the S-NSSAI sent to the SMF. Local TS 24.501
// v19 procedures permit the UE to omit S-NSSAI from the PDU Session
// Establishment Request; in that case the AMF uses a slice already allowed
// during registration. A UE-provided S-NSSAI is accepted only when the same
// complete S-NSSAI is in the registration-time 3GPP-access Allowed NSSAI.
// It does not fall back to Requested NSSAI or invent a deployment-wide slice.
func pduSessionSNSSAI(u *UECtx, requested *nas.SNSSAI) (*common.Snssai, error) {
	if u == nil {
		return nil, fmt.Errorf("UE context is nil")
	}
	if u.AllowedNssaiJSON == "" {
		return nil, fmt.Errorf("registration-time Allowed NSSAI is absent")
	}
	var authorized NssfAuthorizedSliceInfo
	if err := json.Unmarshal([]byte(u.AllowedNssaiJSON), &authorized); err != nil {
		return nil, fmt.Errorf("decode registration-time Allowed NSSAI: %w", err)
	}
	allowed := make([]*common.Snssai, 0, 8)
	for _, access := range authorized.AllowedNssaiList {
		if access.AccessType != "3GPP_ACCESS" {
			continue
		}
		for _, entry := range access.AllowedSnssaiList {
			if !validNssfSNSSAI(entry.AllowedSnssai) {
				return nil, fmt.Errorf("registration-time Allowed NSSAI contains malformed S-NSSAI")
			}
			selected := &common.Snssai{Sst: entry.AllowedSnssai.SST}
			if entry.AllowedSnssai.SD != "" {
				sd := entry.AllowedSnssai.SD
				selected.Sd = &sd
			}
			allowed = append(allowed, selected)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("no valid registration-authorized 3GPP-access S-NSSAI is available")
	}
	if requested == nil {
		return allowed[0], nil
	}
	selected := nasSnssaiToCommon(requested)
	if selected == nil || selected.Sst < 1 || selected.Sst > 255 {
		return nil, fmt.Errorf("UE-provided S-NSSAI is malformed")
	}
	for _, candidate := range allowed {
		if commonSNSSAIEqual(candidate, selected) {
			return candidate, nil
		}
	}
	return nil, fmt.Errorf("UE-provided S-NSSAI is not registration-authorized")
}

func commonSNSSAIEqual(a, b *common.Snssai) bool {
	if a == nil || b == nil || a.Sst != b.Sst {
		return false
	}
	aSD, bSD := "", ""
	if a.Sd != nil {
		aSD = strings.ToLower(*a.Sd)
	}
	if b.Sd != nil {
		bSD = strings.ToLower(*b.Sd)
	}
	return aSD == bSD
}
