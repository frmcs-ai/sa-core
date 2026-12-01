// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// availability.go — Nnssf_NSSAIAvailability handlers (TS 29.531 §5.3):
// the AMF-facing Update (PUT) / Delete of the S-NSSAIs an NF supports
// per TAI. The per-NF availability lives in UDSF (realm=nssf) so any
// NSSF replica can serve a subsequent update/delete a killed peer's
// record; NSSelection reads the same store to authorise slices.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnssf_nssaiavailability"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF realm/storage for per-NF NSSAI availability.
const (
	availRealm   = "nssf"
	availStorage = "nssai-availability"
)

// StateClient is the narrow platform/state surface the availability
// handlers need.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// AvailabilityRecord is the UDSF-persisted per-NF availability.
type AvailabilityRecord struct {
	NfID    string                    `json:"nfId"`
	Info    gen.NssaiAvailabilityInfo `json:"info"`
	Updated time.Time                 `json:"updated"`
}

// AvailabilityHandlers implements Nnssf_NSSAIAvailability.
type AvailabilityHandlers struct {
	st     StateClient
	logger *slog.Logger
}

// NewAvailability constructs the handlers. st must be non-nil.
func NewAvailability(st StateClient, logger *slog.Logger) *AvailabilityHandlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &AvailabilityHandlers{st: st, logger: logger}
}

// AvailabilityRouter mounts the paths; the app mounts it under
// /nnssf-nssaiavailability/v1.
func AvailabilityRouter(h *AvailabilityHandlers) http.Handler {
	r := chi.NewRouter()
	r.Put("/nssai-availability/{nfId}", h.Put)
	r.Delete("/nssai-availability/{nfId}", h.Delete)
	return r
}

// Put implements TS 29.531 §5.3.2.2 — store the S-NSSAIs the NF
// supports per TAI and return the authorised availability. This NSSF
// authorises everything the NF reports (no operator restriction
// policy yet); the response mirrors the request per-TAI.
func (h *AvailabilityHandlers) Put(w http.ResponseWriter, r *http.Request) {
	nfID := chi.URLParam(r, "nfId")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "read body: "+err.Error())
		return
	}
	var info gen.NssaiAvailabilityInfo
	if err := json.Unmarshal(body, &info); err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "NssaiAvailabilityInfo decode: "+err.Error())
		return
	}
	if len(info.SupportedNssaiAvailabilityData) == 0 {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "supportedNssaiAvailabilityData is mandatory")
		return
	}

	rec, err := json.Marshal(AvailabilityRecord{NfID: nfID, Info: info, Updated: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "encode record: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), availRealm, availStorage, nfID, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "persist availability: "+err.Error())
		return
	}
	h.logger.Info("nssf: NSSAI availability updated", "nfId", nfID, "tais", len(info.SupportedNssaiAvailabilityData))

	// Authorise everything reported (mirror per-TAI); a real NSSF
	// applies operator restriction policy here.
	auth := gen.AuthorizedNssaiAvailabilityInfo{}
	for _, d := range info.SupportedNssaiAvailabilityData {
		auth.AuthorizedNssaiAvailabilityData = append(auth.AuthorizedNssaiAvailabilityData,
			gen.AuthorizedNssaiAvailabilityData{
				Tai:                 d.Tai,
				SupportedSnssaiList: d.SupportedSnssaiList,
			})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(auth)
}

// Delete implements TS 29.531 §5.3.2.3 — remove the stored
// availability for an NF.
func (h *AvailabilityHandlers) Delete(w http.ResponseWriter, r *http.Request) {
	nfID := chi.URLParam(r, "nfId")
	if _, err := h.st.GetRecord(r.Context(), availRealm, availStorage, nfID); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "unknown nfId "+nfID)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "read availability: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), availRealm, availStorage, nfID); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "delete availability: "+err.Error())
		return
	}
	h.logger.Info("nssf: NSSAI availability deleted", "nfId", nfID)
	w.WriteHeader(http.StatusNoContent)
}

func (h *AvailabilityHandlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
