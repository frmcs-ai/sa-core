// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the PCF's Npcf_SMPolicyControl handlers
// (TS 29.512 §4.2.2.2 Create, §4.2.5 Delete).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	udrgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	pcfclient "github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/policy"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2 protocol/application errors.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// UDSF realm/storage for SM Policy Associations.
const (
	realm   = "pcf"
	storage = "sm-policies"
)

// StateClient is the narrow platform/state surface the PCF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// Association is the UDSF-persisted SM Policy Association: the
// context the SMF posted plus the decision this PCF issued. Any
// replica can serve the Delete (and, later, Update) from it.
type Association struct {
	Context  gen.SmPolicyContextData `json:"context"`
	Decision gen.SmPolicyDecision    `json:"decision"`
	Created  time.Time               `json:"created"`
}

// Handlers implements the SM policy endpoints against the loaded
// policy + UDSF. No in-memory association state.
type Handlers struct {
	policy *policy.Policy
	st     StateClient
	udr    UDRClient
	amf    AMFDelivererClient
	smf    SMFNotifyClient
	af     AFNotifyClient
	logger *slog.Logger
}

// UDRClient is the Nudr policy-data surface (internal/client.UDR).
// Optional — set via WithUDR; nil skips the UDR policy fetch so the
// configured YAML policy stands alone.
type UDRClient interface {
	GetSmPolicyData(ctx context.Context, supi string) (*udrgen.SmPolicyData, error)
}

// AMFDelivererClient is the Namf_Communication surface used to push UE
// policy (URSP) to a UE (internal/client.AMF). Optional — set via
// WithAMF; nil ⇒ the UE policy association is created but not delivered.
type AMFDelivererClient interface {
	DeliverUEPolicy(ctx context.Context, supi string, container []byte) error
}

// WithUDR enables the Nudr SM Policy Data fetch at SM Policy
// Association establishment. Returns the receiver for chaining.
func (h *Handlers) WithUDR(udr UDRClient) *Handlers {
	h.udr = udr
	return h
}

// WithAMF enables URSP delivery to the UE via N1N2MessageTransfer.
// Returns the receiver for chaining.
func (h *Handlers) WithAMF(amf AMFDelivererClient) *Handlers {
	h.amf = amf
	return h
}

// New constructs a Handlers.
func New(p *policy.Policy, st StateClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{policy: p, st: st, logger: logger}
}

// Router mounts the Npcf_SMPolicyControl paths. Mounted by the app
// under /npcf-smpolicycontrol/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/sm-policies", h.CreateSMPolicy)
	r.Post("/sm-policies/{smPolicyId}/update", h.UpdateSMPolicy)
	r.Post("/sm-policies/{smPolicyId}/delete", h.DeleteSMPolicy)
	return r
}

// UpdateSMPolicy implements TS 29.512 §4.2.4 — SM Policy Association
// modification. The SMF reports policy-control request triggers; the
// PCF re-evaluates the association and returns updated decisions. Any
// replica serves it from the UDSF-held association.
func (h *Handlers) UpdateSMPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "smPolicyId")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var upd gen.SmPolicyUpdateContextData
	if err := json.Unmarshal(body, &upd); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "SmPolicyUpdateContextData decode: "+err.Error())
		return
	}

	rec, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown smPolicyId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read association: "+err.Error())
		return
	}
	var assoc Association
	if err := json.Unmarshal(rec.Body, &assoc); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode association: "+err.Error())
		return
	}

	// Re-evaluate the policy from the stored context (a real PCF would
	// factor the reported triggers/usage into the decision; this slice
	// re-derives YAML + UDR overlay so the association's decision stays
	// authoritative — same derivation as Create and UpdateNotify).
	assoc.Decision = h.deriveDecision(r.Context(), &assoc.Context)

	raw, err := json.Marshal(assoc)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode association: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        raw,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist association: "+err.Error())
		return
	}
	nTriggers := 0
	if upd.RepPolicyCtrlReqTriggers != nil {
		nTriggers = len(*upd.RepPolicyCtrlReqTriggers)
	}
	nReports := 0
	if upd.RuleReports != nil {
		nReports = len(*upd.RuleReports)
	}
	h.logger.Info("pcf: SM policy association updated",
		"smPolicyId", id, "triggers", nTriggers, "ruleReports", nReports)

	// Reverse AF-notification loop (TS 29.514 §4.2.5.2): the SMF's
	// ruleReports carry the PCC-rule enforcement outcome (a QoS flow the
	// gNB admitted or refused). Map each reported rule back to the owning
	// AF app session and, if it subscribed, notify it — best-effort,
	// after the association is persisted (afnotify.go). Respond to the
	// SMF regardless.
	if upd.RuleReports != nil {
		h.notifyAFFromRuleReports(r.Context(), apiRoot(r), *upd.RuleReports)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(assoc.Decision); err != nil {
		h.logger.Error("pcf: encode decision", "err", err)
	}
}

// smPolicyID derives the association ID from (SUPI, PDU session ID).
// TS 29.512 leaves the format PCF-internal; a deterministic ID makes
// Create idempotent across stateless replicas.
func smPolicyID(supi common.Supi, psi common.PduSessionId) string {
	return fmt.Sprintf("%s-%d", supi, psi)
}

// CreateSMPolicy implements TS 29.512 §4.2.2.2 (SM Policy
// Association establishment).
func (h *Handlers) CreateSMPolicy(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var ctxData gen.SmPolicyContextData
	if err := json.Unmarshal(body, &ctxData); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "SmPolicyContextData decode: "+err.Error())
		return
	}
	if ctxData.Supi == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "supi is mandatory")
		return
	}
	if ctxData.Dnn == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "dnn is mandatory")
		return
	}
	if ctxData.NotificationUri == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "notificationUri is mandatory")
		return
	}

	// YAML rule + UDR operator SM policy data overlay (TS 29.519
	// §5.2.3.3.1): a per-(S-NSSAI, DNN) entry overrides the configured
	// charging method. UDR unreachable or absent ⇒ the YAML decision
	// stands. Shared with the AF-triggered re-evaluation (updatenotify.go).
	decision := h.deriveDecision(r.Context(), &ctxData)

	id := smPolicyID(ctxData.Supi, ctxData.PduSessionId)
	assoc := Association{Context: ctxData, Decision: decision, Created: time.Now().UTC()}
	rec, err := json.Marshal(assoc)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode association: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist association: "+err.Error())
		return
	}

	// Index the association for AF session binding (TS 29.513 §6.2):
	// SUPI → (DNN → smPolicyId), consumed by the Npcf_PolicyAuthorization
	// trigger in updatenotify.go. Best-effort — see putBinding.
	h.putBinding(r.Context(), string(ctxData.Supi), ctxData.Dnn, id)

	h.logger.Info("pcf: SM policy association created",
		"smPolicyId", id,
		"dnn", ctxData.Dnn,
		"pduSessionId", ctxData.PduSessionId)

	w.Header().Set("Content-Type", "application/json")
	// Location per TS 29.512 §4.2.2.2 — the Individual SM Policy URI.
	w.Header().Set("Location",
		fmt.Sprintf("%s/npcf-smpolicycontrol/v1/sm-policies/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(decision); err != nil {
		h.logger.Error("pcf: encode decision", "err", err)
	}
}

// DeleteSMPolicy implements TS 29.512 §4.2.5
// (Npcf_SMPolicyControl_Delete).
func (h *Handlers) DeleteSMPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "smPolicyId")
	if id == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "smPolicyId is mandatory")
		return
	}
	rec, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown smPolicyId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read association: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete association: "+err.Error())
		return
	}
	// Prune the session-binding index entry (best-effort — a stale
	// entry is also caught by the not-found check at re-evaluation).
	var assoc Association
	if err := json.Unmarshal(rec.Body, &assoc); err == nil {
		h.dropBinding(r.Context(), string(assoc.Context.Supi), assoc.Context.Dnn, id)
	}
	h.logger.Info("pcf: SM policy association deleted", "smPolicyId", id)
	w.WriteHeader(http.StatusNoContent)
}

// decisionFromRule renders a policy rule as the TS 29.512 §5.6.2.4
// SmPolicyDecision with one session rule (§5.6.2.7).
func decisionFromRule(rule policy.Rule) gen.SmPolicyDecision {
	ambr := common.Ambr{
		Uplink:   common.BitRate(rule.SessAmbr.Uplink),
		Downlink: common.BitRate(rule.SessAmbr.Downlink),
	}
	fiveQi := common.N5Qi(rule.Qos.FiveQi)
	arpLevel := common.ArpPriorityLevel(rule.Qos.ArpLevel)
	qos := gen.AuthorizedDefaultQos{
		N5qi: &fiveQi,
		Arp: &common.Arp{
			PriorityLevel: &arpLevel,
			PreemptCap:    common.NOTPREEMPT,
			PreemptVuln:   common.NOTPREEMPTABLE,
		},
	}
	sess := gen.SessionRule{
		SessRuleId:   "default",
		AuthSessAmbr: &ambr,
		AuthDefQos:   &qos,
	}
	online, offline := rule.Online, rule.Offline
	return gen.SmPolicyDecision{
		SessRules: &map[string]gen.SessionRule{sess.SessRuleId: sess},
		Online:    &online,
		Offline:   &offline,
	}
}

// applyUDROverride folds the UDR per-DNN policy onto a decision built
// from configured policy: the charging method (online/offline) per
// TS 29.519 §5.4.2.15. The aggregate GBR caps are carried on DnnPolicy
// for the caller to log/enforce; the generated SmPolicyDecision here
// models session-AMBR + default QoS, not a per-QoS GBR, so GBR is not
// folded into the wire decision.
func applyUDROverride(decision *gen.SmPolicyDecision, dp pcfclient.DnnPolicy) {
	if dp.Online != nil {
		v := *dp.Online
		decision.Online = &v
	}
	if dp.Offline != nil {
		v := *dp.Offline
		decision.Offline = &v
	}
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
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
