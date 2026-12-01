// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the TSCTSF's Ntsctsf_TimeSynchronization
// handlers (TS 29.565 §5.2.2.2 ConfigCreate, §5.2.2.7.2 ConfigDelete).
//
// The time-sync exposure subscription lives in UDSF (realm=tsctsf) so
// any replica can serve the ConfigDelete for a subscription a killed
// peer created. TSC app-sessions fan out to the PCF
// (Npcf_PolicyAuthorization, see qos.go) when a PCF client is wired;
// the (g)PTP grandmaster wiring is a later slice — the SBI surface
// and stateless posture are real.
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
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/ntsctsf_timesynchronization"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
	causeUpstream = "UPSTREAM_ERROR"
)

// UDSF realm/storage for time-sync exposure subscriptions.
const (
	realm   = "tsctsf"
	storage = "timesync-subs"
)

// StateClient is the narrow platform/state surface the TSCTSF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// Subscription is the UDSF-persisted time-sync exposure subscription.
type Subscription struct {
	Config  gen.TimeSyncExposureSubsc `json:"config"`
	Created time.Time                 `json:"created"`
}

// PcfClient is the narrow Npcf_PolicyAuthorization surface the
// TSCTSF needs for the TSC-QoS fan-out (implemented by
// nf/tsctsf/internal/client.PCF). Nil disables the fan-out.
type PcfClient interface {
	CreateAppSession(ctx context.Context, asc pa.AppSessionContext) (string, error)
	DeleteAppSession(ctx context.Context, appSessionID string) error
}

// Handlers implements the Ntsctsf_TimeSynchronization endpoints.
type Handlers struct {
	st     StateClient
	pcf    PcfClient // nil ⇒ TSC app-sessions are accepted without PCF fan-out
	logger *slog.Logger

	// notifURI is the notification URI handed to the PCF in
	// AppSessionContextReqData (mandatory per TS 29.514).
	notifURI string
}

// New constructs a Handlers. pcf may be nil (no TSC-QoS fan-out);
// notifURI is required when pcf is set.
func New(st StateClient, pcf PcfClient, notifURI string, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, pcf: pcf, notifURI: notifURI, logger: logger}
}

// Router mounts the Ntsctsf_TimeSynchronization paths; the app mounts
// it under /ntsctsf-time-sync/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/subscriptions", h.ConfigCreate)
	r.Delete("/subscriptions/{subscriptionId}", h.ConfigDelete)
	return r
}

// ConfigCreate implements TS 29.565 §5.2.2.2 (ConfigCreate).
func (h *Handlers) ConfigCreate(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var cfg gen.TimeSyncExposureSubsc
	if err := json.Unmarshal(body, &cfg); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "TimeSyncExposureSubsc decode: "+err.Error())
		return
	}
	if cfg.Dnn == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "dnn is mandatory")
		return
	}
	if cfg.SubsNotifUri == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "subsNotifUri is mandatory")
		return
	}

	id := uuid.NewString()
	rec, err := json.Marshal(Subscription{Config: cfg, Created: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode subscription: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist subscription: "+err.Error())
		return
	}
	h.logger.Info("tsctsf: time-sync subscription created", "subscriptionId", id, "dnn", cfg.Dnn)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/ntsctsf-time-sync/v1/subscriptions/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(cfg)
}

// ConfigDelete implements TS 29.565 §5.2.2.7.2 (ConfigDelete).
func (h *Handlers) ConfigDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "subscriptionId")
	if _, err := h.st.GetRecord(r.Context(), realm, storage, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown subscriptionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read subscription: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete subscription: "+err.Error())
		return
	}
	h.logger.Info("tsctsf: time-sync subscription deleted", "subscriptionId", id)
	w.WriteHeader(http.StatusNoContent)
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
