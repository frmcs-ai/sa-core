// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"errors"
	"io"
	"net/http"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

// QuerySmPolicyData implements TS 29.519 §5.2.3.3.1 — read the SM Policy
// Data for a SUPI. The stored SmPolicyData JSON is forwarded verbatim.
func (h *Handlers) QuerySmPolicyData(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	raw, err := h.store.GetSmPolicyData(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no sm-policy-data for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// CreateSmPolicyData implements TS 29.519 §5.2 — provision (upsert) the
// SM Policy Data. The SmPolicyData body is persisted as opaque JSON.
func (h *Handlers) CreateSmPolicyData(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	if len(raw) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "empty body")
		return
	}
	if err := h.store.PutSmPolicyData(r.Context(), ueId, raw); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
