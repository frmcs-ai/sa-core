// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Network-side 5GSM timer supervision — T3591 (PDU SESSION
// MODIFICATION COMMAND, TS 24.501 §6.3.2) and T3592 (PDU SESSION
// RELEASE COMMAND, TS 24.501 §6.3.3), values per TS 24.501
// Table 10.3.2 via infra/timers.
//
// Design: the SMF has no per-session FSM (its SM context is a plain
// UDSF record mutated by SBI handlers), so instead of introducing a
// fsm.PersistentDispatcher just for two timers, the handlers arm the
// platform/scheduler directly and OnTimerExpired re-loads the SM
// context from the UDSF and acts on what it finds. That keeps timer
// state exactly where the rest of the session state already lives
// and stays idempotent against stale fires: a fire whose context is
// gone, or whose PendingProc no longer matches, is dropped — the
// UDSF record is the single source of truth.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Scheduler event types routed back through scheduler.Config.OnFire.
// The etcd prefix (SMF_SCHEDULER_PREFIX) is shared by every SMF timer,
// so these values must stay distinct from the PFCP heartbeat event
// defined in package smf (which uses 1000+).
const (
	// EventT3591Expired — the PDU SESSION MODIFICATION COMMAND
	// retransmission timer fired (TS 24.501 §6.3.2.5 a).
	EventT3591Expired = 1
	// EventT3592Expired — the PDU SESSION RELEASE COMMAND
	// retransmission timer fired (TS 24.501 §6.3.3.5 a).
	EventT3592Expired = 2
	// EventT3590Expired — the PDU SESSION AUTHENTICATION COMMAND
	// retransmission timer fired (TS 24.501 §6.3.1.2.3 a).
	EventT3590Expired = 3
)

// Persistent timer IDs (unique per entityKey = smContextRef).
const (
	TimerT3590 = "T3590"
	TimerT3591 = "T3591"
	TimerT3592 = "T3592"
)

// SMContext.PendingProc values. SECONDARY-AUTH is the
// PENDING-SECONDARY-AUTH establishment state: resources are
// allocated but the ESTABLISHMENT ACCEPT is withheld until the DN
// concludes the EAP exchange (TS 24.501 §6.3.1, secondaryauth.go).
const (
	pendingModify        = "MODIFY"
	pendingRelease       = "RELEASE"
	pendingSecondaryAuth = "SECONDARY-AUTH"
)

// gsmCauseRegularDeactivation — 5GSM cause #36 "regular deactivation"
// (TS 24.501 §9.11.4.2).
const gsmCauseRegularDeactivation = 36

// 5GSM cause values used to reject a UE-requested PDU session
// modification (TS 24.501 §6.4.2.4.1, §9.11.4.2).
const (
	// gsmCauseSemanticErrorInPacketFilters — #44: the UE tried to
	// modify or delete packet filter(s) it did not create (§6.4.2.4.1:
	// "If the UE initiates the UE-requested PDU session modification
	// procedure to modify or delete the packet filter(s) which were
	// created by the network without a request from the UE, the SMF
	// shall include the 5GSM cause value #44").
	gsmCauseSemanticErrorInPacketFilters = 44
	// gsmCauseRequestRejectedUnspecified — #31: catch-all decline
	// (§6.4.2.4.1 cause list) for a request the SMF cannot honour.
	gsmCauseRequestRejectedUnspecified = 31
	// gsmCauseInvalidPDUSessionIdentity — #43 (§6.4.2.4.1 cause list).
	gsmCauseInvalidPDUSessionIdentity = 43
)

// TimerScheduler is the narrow platform/scheduler surface the SMF
// needs: etcd-persisted, leader-fired timers that survive pod
// restarts (the NAS-level supervision timers MUST NOT live in pod
// memory — a replica dying would silently drop the retransmission
// duty the spec puts on the network).
type TimerScheduler interface {
	Arm(ctx context.Context, entityKey string, op fsm.TimerOp) error
	Cancel(ctx context.Context, entityKey, timerID string) error
}

// WithTimers enables persistent T3591/T3592 supervision. Returns the
// receiver for chaining. Nil scheduler (the default) disables the
// N1 command supervision — same posture as the AMF without etcd.
func (h *Handlers) WithTimers(sched TimerScheduler) *Handlers {
	h.sched = sched
	return h
}

// NotificationRouter mounts the callback endpoints whose URIs the SMF
// hands to peers under cfg.NotificationBase (the PCF is given
// {base}/callbacks/sm-policy/{ref} as notificationUri, and its
// UpdateNotify posts to {notificationUri}/update per TS 29.512
// §4.2.3.2); the app mounts this router at /callbacks.
func NotificationRouter(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/sm-policy/{smContextRef}/update", h.SmPolicyUpdateNotify)
	return r
}

// smPolicyNotification is the Npcf_SMPolicyControl_UpdateNotify body
// (TS 29.512 §4.2.3.2 SM Policy Association Update request). The
// generated npcf bindings cover the server side only, so the narrow
// callback shape is declared here.
type smPolicyNotification struct {
	SmPolicyDecision *npcf.SmPolicyDecision `json:"smPolicyDecision,omitempty"`
}

// SmPolicyUpdateNotify handles the PCF's SM Policy Association
// UpdateNotify (TS 29.512 §4.2.3.2, posted to
// {notificationUri}/update). A changed policy decision becomes a
// network-requested PDU session modification: the SMF sends the PDU
// SESSION MODIFICATION COMMAND as N1 SM payload via the AMF's
// N1N2MessageTransfer and starts timer T3591 (TS 24.501 §6.3.2.2).
// The command payload and the retransmission counter are persisted in
// the SM context so any replica can serve the T3591 expiries.
func (h *Handlers) SmPolicyUpdateNotify(w http.ResponseWriter, r *http.Request) {
	ref := chi.URLParam(r, "smContextRef")
	var notif smPolicyNotification
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&notif); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "SmPolicyNotification decode: "+err.Error())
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

	// Fold the new decision over the session's current QoS — the PCF
	// decision has the final word (TS 29.512 §4.2.3.5 authorized
	// session-AMBR provisioning).
	prevAmbrUL, prevAmbrDL := smCtx.AmbrUplink, smCtx.AmbrDownlink
	cur := qosDefaults{
		ambrUL: smCtx.AmbrUplink, ambrDL: smCtx.AmbrDownlink,
		fiveQI: smCtx.FiveQI, arpLevel: smCtx.ARPLevel,
	}
	ambrUL, ambrDL, fiveQI, arpLevel := decisionQoS(notif.SmPolicyDecision, cur)
	smCtx.AmbrUplink, smCtx.AmbrDownlink = ambrUL, ambrDL
	smCtx.FiveQI, smCtx.ARPLevel = fiveQI, arpLevel

	// QoS-flow binding (TS 23.503 §6.1.3.2.4): project the decision's
	// pccRules/qosDecs onto the session's dedicated-flow set. NULL map
	// entries release flows (TS 29.512 §4.2.6.2.2); new rules allocate
	// QFIs; changed rules are released + re-created under their QFI.
	wantedFlows, err := flowsFromDecision(notif.SmPolicyDecision, smCtx.Flows)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "PCC rule binding: "+err.Error())
		return
	}
	creates, releases := diffFlows(smCtx.Flows, wantedFlows)

	// N4-level enforcement of the modified Session-AMBR: Session
	// Modification with Update QER on the session-level QER installed
	// at establishment (TS 29.244 §7.5.4.5 — only the MBR IE is sent,
	// per Table 7.5.4.5-1 NOTE 1 unmodified IEs are omitted). Sessions
	// established before QER support carry QERID 0 and keep the
	// NAS-only legacy behaviour. Best-effort: an N4 failure doesn't
	// block the N1 leg — the UE-side procedure is the one under
	// T3591 supervision.
	if smCtx.QERID != 0 {
		if err := h.n4cFor(smCtx.UpfID).UpdateSessionAMBR(ctx, smCtx.UPSEID, smCtx.QERID,
			kbpsFromBitRate(ambrUL), kbpsFromBitRate(ambrDL)); err != nil {
			h.logger.Warn("smf: N4 Update QER for modified Session-AMBR failed",
				"ref", ref, "err", err)
		}
	}

	// N4 flow teardown / creation (TS 29.244 §7.5.4): releases first
	// so a replaced rule's PDR/QER IDs are free before the re-create.
	// Best-effort like the AMBR leg — the N1 procedure under T3591 is
	// the supervised part; a lost N4 leg is re-driven by the next
	// UpdateNotify (the PCF re-notifies until the persisted decision
	// converges) or by the association-recovery sweep.
	if len(releases) > 0 {
		rel := make([]n4.QoSFlowParams, 0, len(releases))
		for _, f := range releases {
			rel = append(rel, n4FlowParams(f))
		}
		if err := h.n4cFor(smCtx.UpfID).ReleaseQoSFlows(ctx, smCtx.UPSEID, rel); err != nil {
			h.logger.Warn("smf: N4 release of dedicated QoS flows failed", "ref", ref, "err", err)
		}
	}
	if len(creates) > 0 {
		cre := make([]n4.QoSFlowParams, 0, len(creates))
		for _, f := range creates {
			cre = append(cre, n4FlowParams(f))
		}
		if err := h.n4cFor(smCtx.UpfID).CreateQoSFlows(ctx, smCtx.UPSEID, smCtx.DNN, cre); err != nil {
			h.logger.Warn("smf: N4 creation of dedicated QoS flows failed", "ref", ref, "err", err)
		}
	}
	smCtx.Flows = wantedFlows

	// ULCL reconciliation (TS 23.502 §4.3.6.2 AF influence on traffic
	// routing → TS 23.501 §5.6.4.2 UL CL insertion/removal, ulcl.go):
	// rules whose TrafficControlData routes to a configured local DNAI
	// get a classifier; removed routing tears it down.
	ulclChanged := h.applyULCL(ctx, smCtx, notif.SmPolicyDecision)

	// A decision whose only effect is traffic routing is invisible to
	// the UE — same PDU session, same IP, no NAS (TS 23.501 §5.6.4.2:
	// "The UE is unaware of the traffic diversion by the UL CL and
	// does not involve in both the insertion and the removal of" the
	// UL CL). Persist the topology and answer without a MODIFICATION
	// COMMAND. Decisions without a ULCL delta keep the legacy
	// unconditional-N1 path byte-identical.
	if ulclChanged && len(creates)+len(releases) == 0 &&
		ambrUL == prevAmbrUL && ambrDL == prevAmbrDL {
		if err := h.persist(ctx, smCtx); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
			return
		}
		h.logger.Info("smf: SM policy update — ULCL-only change, no N1 signalling (TS 23.501 §5.6.4.2)",
			"ref", ref, "ulcls", len(smCtx.ULCLs))
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// NAS QoS rule operations for the changed flows (TS 24.501
	// §9.11.4.13 / §9.11.4.12); nil when only the AMBR changed, which
	// keeps the MODIFICATION COMMAND byte-identical to the legacy
	// AMBR-only shape.
	qosRules, qosFlowDescs, err := nasQoSRuleOps(creates, releases)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode QoS rules: "+err.Error())
		return
	}

	// TS 24.501 §6.3.2.2: the SMF sends the PDU SESSION MODIFICATION
	// COMMAND with PTI 0 ("no procedure transaction identity
	// assigned") when the procedure is network-requested.
	n1Cmd, err := buildModificationCommand(uint8(smCtx.PDUSessionID), 0, ambrUL, ambrDL, qosRules, qosFlowDescs)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "build modification command: "+err.Error())
		return
	}

	// N2 leg (TS 38.413 §8.2.3): a flow change must also reach the
	// gNB, or the new QFIs never map onto radio bearers. The PDU
	// Session Resource Modify Request Transfer (§9.3.4.3) rides the
	// SAME N1N2 transfer as the NAS command (TS 29.518 §5.2.2.3.1,
	// n2InfoContent PDU_RES_MOD_REQ) so the gNB delivers NAS + radio
	// reconfiguration as one unit — exactly the establishment shape.
	// An AMBR-only decision (no flow diff) keeps the legacy NAS-only
	// transfer byte-identical.
	var n2Mod []byte
	var modQFIs []uint8
	if len(creates)+len(releases) > 0 {
		adds, rels := n2FlowLists(creates, releases)
		n2Mod, err = buildModifyRequestTransfer(bpsFromBitRate(ambrUL), bpsFromBitRate(ambrDL),
			adds, rels, smCtx.ARPLevel)
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "build N2 modify transfer: "+err.Error())
			return
		}
		for _, f := range adds {
			modQFIs = append(modQFIs, f.QFI)
		}
	}

	smCtx.PendingProc = pendingModify
	smCtx.PendingN1 = n1Cmd
	smCtx.PendingN2 = n2Mod
	smCtx.PendingModQFIs = modQFIs
	smCtx.N1Retransmits = 0
	if err := h.persist(ctx, smCtx); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
		return
	}

	if err := h.transferPendingN1N2(ctx, smCtx); err != nil {
		// A lost first send is recovered by the T3591 retransmission.
		// For a CM-IDLE UE the AMF answers ATTEMPTING_TO_REACH_UE and
		// pages (not an error): the retransmissions after the UE's
		// Service Request re-deliver NAS + N2 within the T3591 window.
		h.logger.Warn("smf: N1N2 transfer of MODIFICATION COMMAND failed (T3591 will retransmit)",
			"ref", ref, "err", err)
	}
	if err := h.armN1Timer(ctx, ref, pendingModify); err != nil {
		h.logger.Error("smf: arm T3591", "ref", ref, "err", err)
	}

	h.logger.Info("smf: SM policy update — MODIFICATION COMMAND sent, T3591 running",
		"ref", ref, "ambrUl", ambrUL, "ambrDl", ambrDL,
		"flowsCreated", len(creates), "flowsReleased", len(releases))
	w.WriteHeader(http.StatusNoContent)
}

// handleUplinkN1 processes an uplink 5GSM message the AMF forwarded
// inside Update SM Context — the UE's answer that closes a
// network-requested procedure.
func (h *Handlers) handleUplinkN1(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext, raw []byte) {
	if len(raw) < 4 || raw[0] != 0x2E { // EPD — 5G session management (TS 24.007)
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "n1SmMsg is not a 5GSM message")
		return
	}
	switch raw[3] {
	case nas.MessageTypePDUSessionReleaseRequest:
		// TS 24.501 §6.4.3.3 / TS 23.502 §4.3.4.2: accepting the
		// UE-requested release enters the network-requested release
		// procedure. The distinct handler tears the session resources
		// down once, sends RELEASE COMMAND with the UE's PTI and starts
		// T3592. ReleaseSmContext is deliberately not used: TS 29.502
		// §5.2.2.4.1 forbids UE/5G-AN signalling from that operation.
		h.handleReleaseRequest(ctx, w, ref, smCtx, raw)

	case nas.MessageTypePDUSessionModificationRequest:
		// TS 24.501 §6.4.2 / TS 23.502 §4.3.3.2: the UE-requested PDU
		// session modification. The SMF evaluates the request and
		// either accepts it — performing the network-requested
		// modification procedure (§6.4.2.3: MODIFICATION COMMAND under
		// T3591, reusing SmPolicyUpdateNotify's machinery) — or declines
		// with a MODIFICATION REJECT (§6.4.2.4).
		h.handleModificationRequest(ctx, w, ref, smCtx, raw)

	case nas.MessageTypePDUSessionAuthenticationComplete:
		// TS 24.501 §6.3.1.2.2: the UE's EAP-response answering the
		// PDU SESSION AUTHENTICATION COMMAND — the secondary-auth EAP
		// loop closes here (secondaryauth.go).
		h.handleAuthenticationComplete(ctx, w, ref, smCtx, raw)

	case nas.MessageTypePDUSessionModificationComplete:
		// TS 24.501 §6.3.2.3: "Upon receipt of a PDU SESSION
		// MODIFICATION COMPLETE message, the SMF shall stop timer
		// T3591" and consider the procedure completed. The paired N2
		// modify transfer stops riding retransmissions; PendingModQFIs
		// stays until the gNB's Modify Response folds it (the N1 and
		// N2 answers arrive independently).
		h.cancelN1Timer(ctx, ref, TimerT3591)
		smCtx.PendingProc, smCtx.PendingN1, smCtx.PendingN2, smCtx.N1Retransmits = "", nil, nil, 0
		if err := h.persist(ctx, smCtx); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
			return
		}
		h.logger.Info("smf: PDU SESSION MODIFICATION COMPLETE — T3591 stopped", "ref", ref)
		h.writeUpdated(w, nil)

	case nas.MessageTypePDUSessionModificationCommandReject:
		// TS 24.501 §6.3.2.4: on PDU SESSION MODIFICATION COMMAND
		// REJECT the SMF stops T3591 and aborts the procedure.
		h.cancelN1Timer(ctx, ref, TimerT3591)
		smCtx.PendingProc, smCtx.PendingN1, smCtx.PendingN2, smCtx.N1Retransmits = "", nil, nil, 0
		if err := h.persist(ctx, smCtx); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
			return
		}
		h.logger.Warn("smf: PDU SESSION MODIFICATION COMMAND REJECT — procedure aborted", "ref", ref)
		h.writeUpdated(w, nil)

	case nas.MessageTypePDUSessionReleaseComplete:
		h.handleReleaseComplete(ctx, w, ref, smCtx, raw)

	default:
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"unsupported uplink 5GSM message type")
	}
}

// writeUpdated emits a 200 SmContextUpdatedData.
func (h *Handlers) writeUpdated(w http.ResponseWriter, upCnx *gen.UpCnxState) {
	out := gen.SmContextUpdatedData{UpCnxState: upCnx}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}

// OnTimerExpired is wired (via the app's scheduler.Config.OnFire
// closure) as the T3591/T3592 expiry sink. It runs on the
// leader-elected replica only; the SM context is re-loaded from the
// UDSF so whichever replica owns the fire acts on current state.
func (h *Handlers) OnTimerExpired(ctx context.Context, entityKey string, ev fsm.Event) {
	switch ev.Type {
	case EventT3590Expired:
		h.onN1Expiry(ctx, entityKey, pendingSecondaryAuth)
	case EventT3591Expired:
		h.onN1Expiry(ctx, entityKey, pendingModify)
	case EventT3592Expired:
		h.onN1Expiry(ctx, entityKey, pendingRelease)
	default:
		h.logger.Warn("smf: unknown scheduler event", "entityKey", entityKey, "type", ev.Type)
	}
}

// onN1Expiry implements the network-side abnormal cases for the
// supervision timers:
//
//	TS 24.501 §6.3.1.2.3 a) — on T3590 expiry retransmit the PDU
//	SESSION AUTHENTICATION COMMAND and restart T3590; "This
//	retransmission is repeated four times, i.e. on the fifth expiry
//	of timer T3590, the SMF shall abort the procedure."
//
//	TS 24.501 §6.3.2.5 a) — on T3591 expiry resend the PDU SESSION
//	MODIFICATION COMMAND and restart T3591; "This retransmission is
//	repeated four times, i.e. on the fifth expiry of timer T3591,
//	the SMF shall abort the procedure and enter the state PDU
//	SESSION ACTIVE."
//
//	TS 24.501 §6.3.3.5 a) — same retransmission bound for T3592 /
//	PDU SESSION RELEASE COMMAND; "on the fifth expiry of timer
//	T3592, the SMF shall abort the procedure and perform a local
//	release of the PDU session."
//
// Stale fires are dropped by re-checking the persisted record: a
// context that is gone, or whose PendingProc no longer matches the
// timer, means the procedure already completed on another replica.
func (h *Handlers) onN1Expiry(ctx context.Context, ref, proc string) {
	smCtx, err := h.load(ctx, ref)
	if errors.Is(err, state.ErrNotFound) {
		return // stale fire — session released meanwhile
	}
	if err != nil {
		h.logger.Error("smf: timer expiry: load sm context", "ref", ref, "err", err)
		return
	}
	if smCtx.PendingProc != proc || len(smCtx.PendingN1) == 0 {
		return // stale fire — procedure completed / superseded
	}

	if smCtx.N1Retransmits >= timers.NASMaxRetransmit {
		// Fifth expiry — abort.
		if proc == pendingSecondaryAuth {
			// TS 24.501 §6.3.1.2.3 a): abort the PDU session
			// authentication and authorization procedure — and with
			// it the establishment it gates (secondaryauth.go).
			h.abortSecondaryAuth(ctx, smCtx)
			return
		}
		if proc == pendingRelease {
			// TS 24.501 §6.3.3.5 a): local release. N4/policy/IP were
			// already torn down when the network-requested release began;
			// dropping the record completes the local release.
			if err := h.deleteSMContext(ctx, ref); err != nil && !errors.Is(err, state.ErrNotFound) {
				h.logger.Error("smf: T3592 exhausted: delete sm context", "ref", ref, "err", err)
				return
			}
			h.logger.Warn("smf: T3592 exhausted after 4 retransmissions — local release (TS 24.501 §6.3.3.5)", "ref", ref)
			return
		}
		// TS 24.501 §6.3.2.5 a): abort, back to PDU SESSION ACTIVE.
		// The spec lets the SMF keep either configuration; we keep the
		// already-persisted new one and only drop the pending command.
		smCtx.PendingProc, smCtx.PendingN1, smCtx.PendingN2, smCtx.N1Retransmits = "", nil, nil, 0
		if err := h.persist(ctx, smCtx); err != nil {
			h.logger.Error("smf: T3591 exhausted: persist sm context", "ref", ref, "err", err)
			return
		}
		h.logger.Warn("smf: T3591 exhausted after 4 retransmissions — procedure aborted (TS 24.501 §6.3.2.5)", "ref", ref)
		return
	}

	// Persist the incremented count BEFORE resending so a crash
	// between send and persist can never reset the spec-bounded
	// retransmission budget.
	smCtx.N1Retransmits++
	if err := h.persist(ctx, smCtx); err != nil {
		h.logger.Error("smf: timer expiry: persist retransmit count", "ref", ref, "err", err)
		return
	}
	if err := h.transferPendingN1N2(ctx, smCtx); err != nil {
		h.logger.Warn("smf: N1 retransmission failed (timer re-armed)",
			"ref", ref, "proc", proc, "attempt", smCtx.N1Retransmits, "err", err)
	} else {
		h.logger.Info("smf: N1 command retransmitted",
			"ref", ref, "proc", proc, "attempt", smCtx.N1Retransmits)
	}
	if err := h.armN1Timer(ctx, ref, proc); err != nil {
		h.logger.Error("smf: re-arm supervision timer", "ref", ref, "proc", proc, "err", err)
	}
}

// transferPendingN1N2 (re)transmits the persisted pending command: the
// N1 SM payload plus, when the pending modification changes dedicated
// QoS flows, the paired PDU Session Resource Modify Request Transfer
// (n2InfoContent PDU_RES_MOD_REQ, TS 29.518 §5.2.2.3.1) — NAS and N2
// always travel as one unit until the gNB's Modify Response clears
// PendingN2. Read-only on the SM context: safe from both the notify
// path and the T3591 expiry path (persist-before-send holds).
func (h *Handlers) transferPendingN1N2(ctx context.Context, smCtx *SMContext) error {
	if len(smCtx.PendingN2) > 0 {
		return h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID,
			smCtx.PendingN1, smCtx.PendingN2, namf.PDURESMODREQ, smCtx.SNSSAI)
	}
	return h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID, smCtx.PendingN1, nil, "", smCtx.SNSSAI)
}

// armN1Timer arms (or replaces — scheduler.Arm is upsert) the
// supervision timer for the given pending procedure. Durations come
// from infra/timers (TS 24.501 Table 10.3.2: T3590 = 15 s,
// T3591 = T3592 = 16 s).
func (h *Handlers) armN1Timer(ctx context.Context, ref, proc string) error {
	if h.sched == nil {
		h.logger.Warn("smf: no scheduler — N1 command supervision disabled", "ref", ref, "proc", proc)
		return nil
	}
	op := fsm.TimerOp{
		ID:     TimerT3591,
		After:  timers.T3591,
		OnFire: fsm.Event{Type: EventT3591Expired},
	}
	switch proc {
	case pendingRelease:
		op = fsm.TimerOp{
			ID:     TimerT3592,
			After:  timers.T3592,
			OnFire: fsm.Event{Type: EventT3592Expired},
		}
	case pendingSecondaryAuth:
		op = fsm.TimerOp{
			ID:     TimerT3590,
			After:  timers.T3590,
			OnFire: fsm.Event{Type: EventT3590Expired},
		}
	}
	return h.sched.Arm(ctx, ref, op)
}

// cancelN1Timer stops a supervision timer; cancelling an absent timer
// is a no-op by scheduler contract.
func (h *Handlers) cancelN1Timer(ctx context.Context, ref, timerID string) {
	if h.sched == nil {
		return
	}
	if err := h.sched.Cancel(ctx, ref, timerID); err != nil {
		h.logger.Error("smf: cancel timer", "ref", ref, "timer", timerID, "err", err)
	}
}
