// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the NAIF's application-facing AI API — the
// forward-looking 6G Network AI Function surface.
//
// # Status: forward-looking (pre-standard 6G)
//
// The NAIF is NOT a frozen-spec 3GPP NF (6G / Rel-20+ is not
// standardised). It exposes the stateless intelligence substrate
// (platform/ai) as an in-network AI-as-a-service — model registry,
// inference, and closed-loop (MAPE-K) control — anchored to the Rel-19
// AI/ML framework in TS 23.288 (NWDAF AnLF/MTLF, the ADRF/DCCF/MFAF
// data fabric). It stays stateless: the registry and closed-loop
// knowledge live in UDSF (realm=naif) via platform/ai.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/platform/ai"
)

// Cause strings — TS 29.500 §5.2.7.2 (reused for the forward-looking API).
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// Handlers implements the NAIF AI endpoints over the intelligence
// substrate.
type Handlers struct {
	reg    *ai.Registry
	engine ai.Engine
	mlops  *ai.MLOps
	logger *slog.Logger
}

// New constructs a Handlers over a registry + inference engine. The
// MLOps layer (drift detection + retrain trigger + promote/retire) is
// built over the same registry, with the default RegisterTrainer.
func New(reg *ai.Registry, engine ai.Engine, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{
		reg:    reg,
		engine: engine,
		mlops:  &ai.MLOps{Registry: reg, Trainer: ai.RegisterTrainer{Registry: reg}},
		logger: logger,
	}
}

// Router mounts the NAIF API; the app mounts it under /nnaif-ai/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/models", h.RegisterModel)
	r.Get("/models", h.ListModels)
	r.Get("/models/{modelId}", h.GetModel)
	r.Delete("/models/{modelId}", h.DeregisterModel)
	r.Post("/models/{modelId}/promote", h.PromoteModel)
	r.Post("/inference", h.Infer)
	r.Post("/control", h.Control)
	r.Post("/drift-check", h.DriftCheck)
	return r
}

// RegisterModel registers a model version in the stateless registry.
func (h *Handlers) RegisterModel(w http.ResponseWriter, r *http.Request) {
	var m ai.Model
	if err := decode(w, r, &m); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}
	if m.ID == "" || m.Task == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "id and task are mandatory")
		return
	}
	if m.Status == "" {
		m.Status = ai.StatusReady
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	if err := h.reg.Register(r.Context(), m); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "register model: "+err.Error())
		return
	}
	h.logger.Info("naif: model registered", "modelId", m.ID, "task", m.Task, "version", m.Version)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", fmt.Sprintf("%s/nnaif-ai/v1/models/%s", apiRoot(r), m.ID))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(m)
}

// ListModels returns the registry catalogue.
func (h *Handlers) ListModels(w http.ResponseWriter, r *http.Request) {
	models, err := h.reg.List(r.Context())
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "list models: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(models)
}

// GetModel returns one model by ID.
func (h *Handlers) GetModel(w http.ResponseWriter, r *http.Request) {
	m, err := h.reg.Get(r.Context(), chi.URLParam(r, "modelId"))
	if err != nil {
		h.notFoundOr500(w, err, "get model")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(m)
}

// DeregisterModel removes a model.
func (h *Handlers) DeregisterModel(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "modelId")
	if err := h.reg.Deregister(r.Context(), id); err != nil {
		h.notFoundOr500(w, err, "deregister model")
		return
	}
	h.logger.Info("naif: model deregistered", "modelId", id)
	w.WriteHeader(http.StatusNoContent)
}

// PromoteModel marks a model READY and retires the previous READY
// version for its task (the promote/retire lifecycle) — the operator /
// MTLF calls this when a retrained version has passed evaluation.
func (h *Handlers) PromoteModel(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "modelId")
	m, err := h.mlops.Promote(r.Context(), id)
	if err != nil {
		h.notFoundOr500(w, err, "promote model")
		return
	}
	h.logger.Info("naif: model promoted", "modelId", m.ID, "task", m.Task, "version", m.Version)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(m)
}

// DriftCheckRequest carries a live metric snapshot for a task's served
// model plus the drift threshold (relative deviation).
type DriftCheckRequest struct {
	Task      string             `json:"task"`
	Observed  map[string]float64 `json:"observed"`
	Threshold float64            `json:"threshold"`
}

// DriftCheckResponse reports the drift outcome and, when a retrain was
// triggered, a handle to the new (TRAINING) model version.
type DriftCheckResponse struct {
	Report    ai.DriftReport `json:"report"`
	Retrained *ai.Ref        `json:"retrained,omitempty"`
}

// DriftCheck compares a live metric snapshot against the task's served
// model baseline; on drift it triggers a retrain (a new TRAINING
// version with lineage) — the MLOps closed loop that keeps in-network
// models fresh (anchored to the MTLF model lifecycle, TS 23.288 cl.6).
func (h *Handlers) DriftCheck(w http.ResponseWriter, r *http.Request) {
	var req DriftCheckRequest
	if err := decode(w, r, &req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}
	if req.Task == "" || len(req.Observed) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "task and observed metrics are mandatory")
		return
	}
	if req.Threshold <= 0 {
		req.Threshold = 0.1 // 10% relative deviation default
	}
	report, ref, err := h.mlops.Evaluate(r.Context(), req.Task, req.Observed, req.Threshold)
	if err != nil {
		if errors.Is(err, ai.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no READY model for task "+req.Task)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "drift check: "+err.Error())
		return
	}
	if ref != nil {
		h.logger.Info("naif: drift → retrain triggered",
			"task", req.Task, "metric", report.Metric, "deviation", report.RelDeviation, "newVersion", ref.Version)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(DriftCheckResponse{Report: report, Retrained: ref})
}

// InferenceRequest selects a model (by explicit modelId) and supplies
// the feature vector.
type InferenceRequest struct {
	ModelID  string             `json:"modelId"`
	Features map[string]float64 `json:"features"`
}

// Infer runs inference against a registered model.
func (h *Handlers) Infer(w http.ResponseWriter, r *http.Request) {
	var req InferenceRequest
	if err := decode(w, r, &req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}
	if req.ModelID == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "modelId is mandatory")
		return
	}
	m, err := h.reg.Get(r.Context(), req.ModelID)
	if err != nil {
		h.notFoundOr500(w, err, "get model")
		return
	}
	out, err := h.engine.Infer(r.Context(), m, ai.Input{Features: req.Features})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "inference: "+err.Error())
		return
	}
	h.logger.Info("naif: inference served", "modelId", m.ID, "score", out.Score)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}

// Control runs one closed-loop (MAPE-K) iteration over an observation
// and returns the decision. The plan is a threshold policy; the NAIF
// records the decision in the externalised knowledge log and does not
// itself actuate the network (a real deployment wires an Actuator).
func (h *Handlers) Control(w http.ResponseWriter, r *http.Request) {
	var obs ai.Observation
	if err := decode(w, r, &obs); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}
	if obs.Task == "" || obs.Target == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "target and task are mandatory")
		return
	}
	if obs.At.IsZero() {
		obs.At = time.Now().UTC()
	}
	// Plan policy: ?objective=energy selects the energy-saving band
	// (low load → cell sleep / scale-in); default is the scale-out
	// threshold policy.
	var policy ai.Policy = ai.ThresholdPolicy{Threshold: 0.5, HighAction: ai.ActionScaleOut, LowAction: ai.ActionHold}
	if r.URL.Query().Get("objective") == "energy" {
		policy = ai.EnergyPolicy{Low: 0.2, High: 0.8}
	}
	loop := &ai.ControlLoop{
		Registry: h.reg,
		Engine:   h.engine,
		Policy:   policy,
		Store:    h.reg.Store(),
	}
	d, err := loop.RunOnce(r.Context(), obs)
	if err != nil {
		if errors.Is(err, ai.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no READY model for task "+obs.Task)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "control loop: "+err.Error())
		return
	}
	h.logger.Info("naif: closed-loop decision", "target", d.Target, "action", d.Action, "score", d.Score)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(d)
}

// --- helpers ---

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	return nil
}

func (h *Handlers) notFoundOr500(w http.ResponseWriter, err error, what string) {
	if errors.Is(err, ai.ErrNotFound) {
		h.writeProblem(w, http.StatusNotFound, causeNotFound, "not found")
		return
	}
	h.writeProblem(w, http.StatusInternalServerError, causeInternal, what+": "+err.Error())
}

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
