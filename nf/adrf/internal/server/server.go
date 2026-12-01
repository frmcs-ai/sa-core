// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the ADRF's Nadrf_DataManagement handlers
// (TS 29.575 §4.2.2.2 StorageRequest, §4.2.2.5 RetrievalRequest,
// §4.2.2.9 Delete).
//
// Stored analytics/data records live in UDSF (realm=adrf) so any ADRF
// replica serves the retrieval/delete for a record a killed peer
// stored — the durable sink/source of the AI-native data fabric
// (TS 23.288).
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
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nadrf_datamanagement"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// UDSF realm/storage for ADRF data store records.
const (
	realm   = "adrf"
	storage = "data-store-records"
)

// StateClient is the narrow platform/state surface the ADRF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// StoreRecord is the UDSF-persisted ADRF data store record.
type StoreRecord struct {
	Record  gen.NadrfDataStoreRecord `json:"record"`
	Created time.Time                `json:"created"`
}

// Handlers implements the Nadrf_DataManagement endpoints.
type Handlers struct {
	st     StateClient
	logger *slog.Logger
}

// New constructs a Handlers.
func New(st StateClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, logger: logger}
}

// Router mounts the Nadrf_DataManagement paths; the app mounts it under
// /nadrf-datamanagement/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/data-store-records", h.StorageRequest)
	r.Get("/data-store-records/{storeTransId}", h.RetrievalRequest)
	r.Delete("/data-store-records/{storeTransId}", h.DeleteRecord)
	return r
}

// StorageRequest implements TS 29.575 §4.2.2.2 — store a record.
func (h *Handlers) StorageRequest(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var rec gen.NadrfDataStoreRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "NadrfDataStoreRecord decode: "+err.Error())
		return
	}
	if rec.DataSetTag.DataSetId == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "dataSetTag.dataSetId is mandatory")
		return
	}

	id := uuid.NewString()
	raw, err := json.Marshal(StoreRecord{Record: rec, Created: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode record: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        raw,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist record: "+err.Error())
		return
	}
	h.logger.Info("adrf: data record stored", "storeTransId", id, "dataSetId", rec.DataSetTag.DataSetId)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/nadrf-datamanagement/v1/data-store-records/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(rec)
}

// RetrievalRequest implements TS 29.575 §4.2.2.5 — retrieve a record.
func (h *Handlers) RetrievalRequest(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "storeTransId")
	rec, err := h.load(r.Context(), id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown storeTransId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read record: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(rec.Record)
}

// DeleteRecord implements TS 29.575 §4.2.2.9 — delete a record.
func (h *Handlers) DeleteRecord(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "storeTransId")
	if _, err := h.load(r.Context(), id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown storeTransId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read record: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete record: "+err.Error())
		return
	}
	h.logger.Info("adrf: data record deleted", "storeTransId", id)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) load(ctx context.Context, id string) (*StoreRecord, error) {
	rec, err := h.st.GetRecord(ctx, realm, storage, id)
	if err != nil {
		return nil, err
	}
	var sr StoreRecord
	if err := json.Unmarshal(rec.Body, &sr); err != nil {
		return nil, fmt.Errorf("decode store record: %w", err)
	}
	return &sr, nil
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
