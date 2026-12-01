// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

// QueryUePolicySet implements TS 29.519 clause 5.2.4.3.2 GET on the
// subscriber UE Policy Set resource.
func (h *Handlers) QueryUePolicySet(w http.ResponseWriter, r *http.Request) {
	supi := chi.URLParam(r, "ueId")
	policyStore, ok := h.store.(store.UEPolicyStorage)
	if !ok {
		h.writeProblem(w, http.StatusServiceUnavailable, "", "UE policy storage is unavailable")
		return
	}
	raw, err := policyStore.GetUePolicySet(r.Context(), supi)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no ue-policy-set for "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// CreateOrReplaceUePolicySet implements TS 29.519 clause 5.2.4.3.1 PUT.
// The UDR validates that the body is a JSON object and preserves every
// standards-defined or forward-compatible field verbatim for the PCF.
func (h *Handlers) CreateOrReplaceUePolicySet(w http.ResponseWriter, r *http.Request) {
	supi := chi.URLParam(r, "ueId")
	policyStore, ok := h.store.(store.UEPolicyStorage)
	if !ok {
		h.writeProblem(w, http.StatusServiceUnavailable, "", "UE policy storage is unavailable")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var document map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &document) != nil || document == nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "UePolicySet must be a JSON object")
		return
	}
	if err := policyStore.PutUePolicySet(r.Context(), supi, raw); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
