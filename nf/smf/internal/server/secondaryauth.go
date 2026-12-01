// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// PDU-session secondary authentication/authorization by a DN-AAA
// server — TS 23.502 §4.3.2.3, TS 33.501 §11.1 (EAP-based, the SMF
// is the EAP Authenticator), TS 24.501 §6.3.1 (the NAS transport:
// PDU EAP message reliable transport procedure under timer T3590).
//
// Shape of the integration (TS 33.501 §11.1.2 figure): the DNN's
// establishment runs the normal legs (UDM subscription, NSAC, IP,
// SM policy, N4) and then — before the ESTABLISHMENT ACCEPT — the
// SMF opens the EAP conversation with the DN-AAA (notifying it with
// GPSI + allocated UE IP, step 8) and relays EAP rounds via NAS:
//
//	DN-AAA EAP-Request  → PDU SESSION AUTHENTICATION COMMAND (N1,
//	  §6.3.1.2.1, PTI "no procedure transaction identity assigned",
//	  T3590 started on send)
//	UE EAP-Response     → PDU SESSION AUTHENTICATION COMPLETE
//	  (§6.3.1.2.2, arrives as UpdateSmContext n1SmMsg; T3590
//	  stopped, payload relayed to the DN-AAA)
//
// until the DN concludes. Success ⇒ the EAP-success rides the PDU
// SESSION ESTABLISHMENT ACCEPT (§6.3.1.1 a); failure ⇒ the
// EAP-failure rides the PDU SESSION ESTABLISHMENT REJECT with 5GSM
// cause #29 "user authentication or authorization failed"
// (§6.3.1.1 b, §6.2.x reject text) and the session's resources are
// torn down.
//
// Stateless: the whole in-progress conversation — pending
// AUTHENTICATION COMMAND payload, retransmit count, DN-AAA session
// correlation — lives in the UDSF SM context (PendingProc
// "SECONDARY-AUTH" is the PENDING-SECONDARY-AUTH state). A pod
// dying mid-EAP loses nothing: T3590 fires on the leader replica,
// which reloads the record and retransmits the SAME command with
// the SAME EAP Identifier — exactly the §6.3.1.2.3 a) retransmission
// the UE must tolerate (RFC 3748 §4.1: the peer resends its Response
// to a retransmitted Request with an unchanged Identifier), so the
// procedure RESUMES, it does not restart.
//
// CM handling: the UE is CM-CONNECTED for the whole establishment
// (it just sent the ESTABLISHMENT REQUEST over the N1 signalling
// connection), so the AMF delivers every AUTHENTICATION COMMAND
// downlink directly — no paging leg is ever needed here.
//
// Pass-through: per TS 33.501 §11.1.1 the SMF never interprets the
// EAP method payload — it moves opaque bytes between the NAS EAP
// message IE (TS 24.501 §9.11.2.2) and the DN-AAA adapter. The
// DN-AAA transport is the documented HTTP/JSON stand-in of
// internal/dnaaa (see that package for the TS 29.561 honesty note).
package server

import (
	"context"
	"errors"
	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/dnaaa"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"net/http"
)

// gsmCauseAuthFailed — 5GSM cause #29 "user authentication or
// authorization failed" (TS 24.501 §9.11.4.2), the mandated reject
// cause when DN authentication "completed unsuccessfully".
const gsmCauseAuthFailed = 29

// DNAAAClient is the narrow DN-AAA adapter surface the handlers need
// (internal/dnaaa.Client).
type DNAAAClient interface {
	Start(ctx context.Context, supi, gpsi, dnn, ueIPv4 string) (dnaaa.Exchange, error)
	Continue(ctx context.Context, sessionID string, eapResponse []byte) (dnaaa.Exchange, error)
}

// WithSecondaryAuth enables DN-AAA secondary authentication for the
// given DNNs ("secondaryAuth: required" per-DNN trigger). Returns the
// receiver for chaining. Nil client / empty set (the default) keeps
// every establishment byte-identical to the legacy flow.
func (h *Handlers) WithSecondaryAuth(cli DNAAAClient, dnns map[string]bool) *Handlers {
	h.dnaaa = cli
	h.secAuthDNNs = dnns
	return h
}

// secondaryAuthRequired reports whether the DNN is configured for
// secondary authentication.
func (h *Handlers) secondaryAuthRequired(dnn string) bool {
	return h.dnaaa != nil && h.secAuthDNNs[dnn]
}

// beginSecondaryAuth opens the EAP conversation with the DN-AAA and
// stages the first PDU SESSION AUTHENTICATION COMMAND on the SM
// context (PendingProc = SECONDARY-AUTH, the pending payload and the
// DN-AAA session id all persist with the context — the caller's
// persist covers them). Returns skip=true when the DN-AAA answers an
// immediate SUCCESS (TS 33.501 §11.1.2 step 7: the SMF "may skip
// steps 8 to 15" for a UE the DN has already authorized) — the
// caller proceeds straight to the ACCEPT, which then carries the
// DN's EAP-success.
func (h *Handlers) beginSecondaryAuth(ctx context.Context, smCtx *SMContext, gpsi string) (skip bool, err error) {
	exch, err := h.dnaaa.Start(ctx, smCtx.SUPI, gpsi, smCtx.DNN, smCtx.UEIPv4)
	if err != nil {
		return false, err
	}
	switch exch.Result {
	case dnaaa.ResultSuccess:
		smCtx.EapResult = exch.EAP
		smCtx.DNAuthData = exch.AuthorizationData
		return true, nil
	case dnaaa.ResultChallenge:
		cmd, err := buildAuthenticationCommand(uint8(smCtx.PDUSessionID), exch.EAP)
		if err != nil {
			return false, err
		}
		smCtx.PendingProc = pendingSecondaryAuth
		smCtx.PendingN1 = cmd
		smCtx.N1Retransmits = 0
		smCtx.SecAuthSessionID = exch.SessionID
		return false, nil
	default:
		// An immediate FAILURE without any EAP round means the DN
		// refuses the identity outright — surface it as an error; the
		// Create rolls back (the UE never entered the EAP exchange,
		// so there is no §6.3.1.1 b) reject to deliver).
		return false, errors.New("dn-aaa refused the authentication start")
	}
}

// pushAuthenticationCommand transfers the staged PDU SESSION
// AUTHENTICATION COMMAND (N1 only — no N2 payload exists during the
// EAP phase) to the AMF. Runs after the Create's 201 so the AMF has
// the SM context ref, mirroring pushN1N2. A lost transfer is
// recovered by the already-armed T3590 retransmission.
func (h *Handlers) pushAuthenticationCommand(smCtx SMContext) {
	ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("SMF_INTERNAL_OPERATION_TIMEOUT"))
	defer cancel()
	if err := h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID, smCtx.PendingN1, nil, "", smCtx.SNSSAI); err != nil {
		h.logger.Warn("smf: N1N2 transfer of AUTHENTICATION COMMAND failed (T3590 will retransmit)",
			"ref", smCtx.Ref, "err", err)
		return
	}
	h.logger.Info("smf: PDU SESSION AUTHENTICATION COMMAND sent, T3590 running", "ref", smCtx.Ref)
}

// handleAuthenticationComplete processes the UE's PDU SESSION
// AUTHENTICATION COMPLETE (TS 24.501 §6.3.1.2.2): stop T3590, relay
// the EAP-response to the DN-AAA, and act on the DN's disposition —
// another COMMAND round, the ACCEPT (success) or the REJECT
// (failure, 5GSM cause #29).
func (h *Handlers) handleAuthenticationComplete(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext, raw []byte) {
	if smCtx.PendingProc != pendingSecondaryAuth || smCtx.SecAuthSessionID == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"no PDU session authentication procedure in progress")
		return
	}
	var complete nas.PDUSessionAuthenticationComplete
	if err := complete.Decode(raw[4:]); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "AUTHENTICATION COMPLETE decode: "+err.Error())
		return
	}

	// §6.3.1.2.2: "the SMF shall stop timer T3590 and provides the
	// EAP message ... to the DN".
	h.cancelN1Timer(ctx, ref, TimerT3590)
	exch, err := h.dnaaa.Continue(ctx, smCtx.SecAuthSessionID, complete.EAPMessage.Value)
	if err != nil {
		// DN-AAA transport failure ≠ authentication failure: keep the
		// procedure pending and re-arm T3590 — the retransmitted
		// COMMAND makes the UE re-answer, retrying this relay within
		// the spec-bounded retransmission budget.
		h.logger.Error("smf: DN-AAA exchange failed; re-arming T3590", "ref", ref, "err", err)
		if err := h.armN1Timer(ctx, ref, pendingSecondaryAuth); err != nil {
			h.logger.Error("smf: re-arm T3590", "ref", ref, "err", err)
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "dn-aaa exchange: "+err.Error())
		return
	}

	switch exch.Result {
	case dnaaa.ResultChallenge:
		// Another EAP round (TS 24.501 §6.3.1.1 "several rounds of
		// exchange"): a fresh COMMAND is a fresh §6.3.1.2.1 send —
		// pending payload replaced, retransmit budget reset, T3590
		// restarted.
		cmd, err := buildAuthenticationCommand(uint8(smCtx.PDUSessionID), exch.EAP)
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "build authentication command: "+err.Error())
			return
		}
		smCtx.PendingN1 = cmd
		smCtx.N1Retransmits = 0
		if err := h.persist(ctx, smCtx); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
			return
		}
		if err := h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID, cmd, nil, "", smCtx.SNSSAI); err != nil {
			h.logger.Warn("smf: N1N2 transfer of AUTHENTICATION COMMAND failed (T3590 will retransmit)",
				"ref", ref, "err", err)
		}
		if err := h.armN1Timer(ctx, ref, pendingSecondaryAuth); err != nil {
			h.logger.Error("smf: arm T3590", "ref", ref, "err", err)
		}
		h.logger.Info("smf: EAP round relayed — next AUTHENTICATION COMMAND sent", "ref", ref)
		h.writeUpdated(w, nil)

	case dnaaa.ResultSuccess:
		// §6.3.1.1 a): the EAP-success rides the ESTABLISHMENT
		// ACCEPT. Clear the pending procedure, persist the DN's
		// authorization data, then drive the normal accept path.
		smCtx.PendingProc, smCtx.PendingN1, smCtx.N1Retransmits = "", nil, 0
		smCtx.SecAuthSessionID = ""
		smCtx.EapResult = exch.EAP
		smCtx.DNAuthData = exch.AuthorizationData
		if err := h.persist(ctx, smCtx); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
			return
		}
		h.logger.Info("smf: secondary authentication succeeded — sending ESTABLISHMENT ACCEPT", "ref", ref)
		h.writeUpdated(w, nil)
		go h.pushN1N2(*smCtx)

	case dnaaa.ResultFailure:
		// §6.3.1.1 b) + the §6.2 reject text: EAP-failure in the
		// ESTABLISHMENT REJECT with 5GSM cause #29; the establishment
		// is over — release every resource and drop the record.
		h.logger.Warn("smf: secondary authentication failed — rejecting the establishment (5GSM cause #29)", "ref", ref)
		h.rejectEstablishment(ctx, smCtx, exch.EAP)
		h.writeUpdated(w, nil)

	}
}

// rejectEstablishment tears the half-established session down and
// delivers the PDU SESSION ESTABLISHMENT REJECT (5GSM cause #29
// "user authentication or authorization failed" + the DN's
// EAP-failure in the EAP message IE — TS 24.501 §6.3.1.1 b). The
// reject is a UE-answered final message with no supervision timer of
// its own in §6.3.1; delivery is best-effort like the ACCEPT push.
func (h *Handlers) rejectEstablishment(ctx context.Context, smCtx *SMContext, eapFailure []byte) {
	h.releaseSessionResources(ctx, smCtx)
	if err := h.deleteSMContext(ctx, smCtx.Ref); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.logger.Error("smf: delete sm context after auth failure", "ref", smCtx.Ref, "err", err)
	}
	// PTI echoes the UE's establishment request (the reject answers
	// that UE-requested procedure, unlike the network-requested
	// COMMAND).
	n1, err := buildEstablishmentReject(uint8(smCtx.PDUSessionID), smCtx.PTI, gsmCauseAuthFailed, eapFailure)
	if err != nil {
		h.logger.Error("smf: build ESTABLISHMENT REJECT", "ref", smCtx.Ref, "err", err)
		return
	}
	if err := h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID, n1, nil, "", smCtx.SNSSAI); err != nil {
		h.logger.Error("smf: N1N2 transfer of ESTABLISHMENT REJECT", "ref", smCtx.Ref, "err", err)
	}
}

// releaseSessionResources releases everything the PDU session owns.
// It is the detached-context wrapper used by compensating failure
// paths; protocol handlers that already detached and bounded their
// work call releaseSessionResourcesWithContext directly.
func (h *Handlers) releaseSessionResources(ctx context.Context, smCtx *SMContext) {
	// THIS FUNCTION IS COMPENSATION BY DEFINITION, so it detaches here
	// rather than trusting each caller to pass a live context.
	//
	// Every caller reaches it on a failure path, and the most common
	// failure -- the peer timing out -- arrives with ctx ALREADY
	// cancelled. On a cancelled context each call below returns
	// instantly with context.Canceled, the warning is logged, and the
	// N4 session, SM policy, charging reference, UE IP and NSAC slot all
	// stay claimed.
	//
	// Measured at 500 PDU establishments/s: 65,919 IP addresses held
	// against 25,811 active sessions. 40,108 leaked, one per timed-out
	// establishment, so each later run began with a smaller pool and the
	// core appeared to degrade when it was leaking.
	//
	// Detaching here fixes every caller at once and cannot be forgotten
	// by a new one.
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	h.releaseSessionResourcesWithContext(rbCtx, smCtx)
}

// releaseSessionResourcesWithContext performs the one resource-teardown
// sequence shared by Release SM Context, UE-requested PDU session release,
// and establishment compensation. The caller owns ctx lifetime.
//
// TS 23.502 §4.3.4.2 requires the SMF to release the UP resources and the
// SM policy association before the PDU session is considered released;
// TS 29.244 §6.3.4 carries the N4 leg as PFCP Session Deletion. Local PSA
// sessions created for ULCL are separate PFCP sessions and must be removed
// before the anchor session is deleted.
func (h *Handlers) releaseSessionResourcesWithContext(ctx context.Context, smCtx *SMContext) {
	h.releaseULCLs(ctx, smCtx)

	if err := h.n4cFor(smCtx.UpfID).DeleteSession(ctx, smCtx.UPSEID); err != nil {
		h.logger.Warn("smf: n4 deletion failed", "ref", smCtx.Ref, "err", err)
	}
	if err := h.pcf.DeleteSMPolicy(ctx, smCtx.SMPolicyID); err != nil {
		h.logger.Warn("smf: sm policy deletion failed", "ref", smCtx.Ref, "err", err)
	}
	if h.chf != nil && smCtx.ChargingRef != "" {
		if err := h.chf.ReleaseCharging(ctx, smCtx.ChargingRef, 0); err != nil {
			h.logger.Warn("smf: charging release failed", "ref", smCtx.Ref, "err", err)
		}
	}
	if err := h.ipamFor(smCtx.UpfID).Release(ctx, smCtx.DNN, smCtx.SUPI, smCtx.PDUSessionID); err != nil {
		h.logger.Warn("smf: ip release failed", "ref", smCtx.Ref, "err", err)
	}
	if h.nsacf != nil && smCtx.NSACIncremented && smCtx.SNSSAI != nil {
		if _, err := h.nsacf.UpdateNumOfPDUs(ctx, smCtx.SUPI, smCtx.PDUSessionID, *smCtx.SNSSAI, false); err != nil {
			h.logger.Warn("smf: NSACF PDU DECREASE failed", "ref", smCtx.Ref, "err", err)
		}
	}
}

// abortSecondaryAuth implements the fifth-expiry abort of TS 24.501
// §6.3.1.2.3 a) ("on the fifth expiry of timer T3590, the SMF shall
// abort the procedure"). The spec stops there — it does not dictate
// the PDU session's fate. Because this deployment only runs the
// procedure when the DNN REQUIRES secondary authentication, an
// aborted procedure means the session can never be accepted: the
// establishment is abandoned with a local release of its resources
// (the UE's own establishment guard, T3580, fails the procedure on
// its side — an unreachable UE cannot receive a reject anyway, which
// is exactly why T3590 exhausted).
func (h *Handlers) abortSecondaryAuth(ctx context.Context, smCtx *SMContext) {
	h.releaseSessionResources(ctx, smCtx)
	if err := h.deleteSMContext(ctx, smCtx.Ref); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.logger.Error("smf: T3590 exhausted: delete sm context", "ref", smCtx.Ref, "err", err)
		return
	}
	h.logger.Warn("smf: T3590 exhausted after 4 retransmissions — secondary authentication aborted, establishment abandoned (TS 24.501 §6.3.1.2.3)",
		"ref", smCtx.Ref)
}
