// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the DCCF's Ndccf_DataManagement
// handlers: Subscribe, Unsubscribe, Ingest, and Fetch.
//
// The data-collection subscription lives in UDSF (realm=dccf) so
// any replica can serve the Unsubscribe for a subscription a killed
// peer created. When an MFAF is configured (WithMFAF, see mfaf.go),
// every ingested datum is also forwarded to the MFAF's fan-out
// resource (TS 23.288 §5A.3.2 — data delivery via a messaging
// framework), asynchronously and best-effort.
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
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/ndccf_datamanagement"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// UDSF realm/storage for data-collection subscriptions.
const (
	realm   = "dccf"
	storage = "data-subscriptions"
)

// StateClient is the narrow platform/state surface the DCCF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// Subscription is the UDSF-persisted data-collection subscription.
type Subscription struct {
	Sub     gen.NdccfDataSubscription `json:"config"`
	Created time.Time                 `json:"created"`
}

// Handlers implements the Ndccf_DataManagement endpoints.
type Handlers struct {
	st     StateClient
	mfaf   *MFAF
	logger *slog.Logger
}

// New constructs a Handlers.
func New(st StateClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, logger: logger}
}

// Router mounts the Ndccf_TimeSynchronization paths; the app mounts
// it under /ndccf-time-sync/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/data-subscriptions", h.Subscribe)
	r.Delete("/data-subscriptions/{subscriptionId}", h.Unsubscribe)
	// Collect-once data plane: sources push OAM samples, consumers Fetch.
	r.Post("/collected-data", h.IngestCollectedData)
	r.Get("/collected-data/{subject}", h.FetchCollectedData)
	return r
}

// Subscribe implements TS 29.565 §5.2.2.2 (Subscribe).
func (h *Handlers) Subscribe(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var sub gen.NdccfDataSubscription
	if err := json.Unmarshal(body, &sub); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "TimeSyncExposureSubsc decode: "+err.Error())
		return
	}
	if sub.DataSub.DataType == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "dataSub.dataType is mandatory")
		return
	}
	if sub.DataNotifUri == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "dataNotifUri is mandatory")
		return
	}

	id := uuid.NewString()
	rec, err := json.Marshal(Subscription{Sub: sub, Created: time.Now().UTC()})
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
	h.logger.Info("dccf: data subscription created", "subscriptionId", id, "dataType", sub.DataSub.DataType)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/ndccf-time-sync/v1/subscriptions/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(sub)
}

// Unsubscribe implements TS 29.565 §5.2.2.7.2 (Unsubscribe).
func (h *Handlers) Unsubscribe(w http.ResponseWriter, r *http.Request) {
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
	h.logger.Info("dccf: data subscription deleted", "subscriptionId", id)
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
