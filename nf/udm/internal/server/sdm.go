// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	sdmgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_sdm"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/client"
)

// SDMStore is the narrow UDR contract the SDM handlers need. Satisfied
// by *client.UDR in production and an inline mock in tests.
type SDMStore interface {
	GetAmData(ctx context.Context, supi string) ([]byte, error)
	GetSmfSelData(ctx context.Context, supi string) ([]byte, error)
	GetSmData(ctx context.Context, supi string) ([]byte, error)
}

// SDMHandlers implements the Nudm_SDM ServerInterface (TS 29.503 §5.2).
// The UDM's SDM service is a stateless read-through to the UDR: it
// forwards the UDR's provisioned subscription data to the AMF.
type SDMHandlers struct {
	udr    SDMStore
	logger *slog.Logger
}

// NewSDM constructs the SDM handlers.
func NewSDM(udr SDMStore, logger *slog.Logger) *SDMHandlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &SDMHandlers{udr: udr, logger: logger}
}

// SDMRouter mounts the Nudm_SDM paths; the app mounts it under
// /nudm-sdm/v2.
func SDMRouter(h *SDMHandlers) http.Handler {
	r := chi.NewRouter()
	return sdmgen.HandlerFromMux(h, r)
}

// GetAmData implements TS 29.503 §5.2.2.2.3 — Access and Mobility
// Subscription Data Retrieval. Forwards the UDR's AM data verbatim
// (same schema on both interfaces), so the UDM adds no re-marshaling.
func (h *SDMHandlers) GetAmData(w http.ResponseWriter, r *http.Request, supi common.Supi) {
	body, err := h.udr.GetAmData(r.Context(), supi)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "USER_NOT_FOUND", "no am-data for "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// GetSmfSelData implements TS 29.503 §5.2.2.2.4 — SMF Selection
// Subscription Data Retrieval. Forwards the UDR's data verbatim.
func (h *SDMHandlers) GetSmfSelData(w http.ResponseWriter, r *http.Request, supi common.Supi) {
	body, err := h.udr.GetSmfSelData(r.Context(), supi)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "USER_NOT_FOUND", "no smf-selection data for "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// GetSmData implements TS 29.503 §5.2.2.2.5 — Session Management
// Subscription Data Retrieval. Forwards the UDR's data verbatim.
func (h *SDMHandlers) GetSmData(w http.ResponseWriter, r *http.Request, supi common.Supi) {
	body, err := h.udr.GetSmData(r.Context(), supi)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "USER_NOT_FOUND", "no sm-data for "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (h *SDMHandlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
