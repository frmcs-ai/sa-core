// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"errors"
	"io"
	"net/http"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

// QuerySmData implements TS 29.505 §5.2.5 — read Session Management
// Subscription Data for a SUPI. The stored JSON array is forwarded
// verbatim.
func (h *Handlers) QuerySmData(w http.ResponseWriter, r *http.Request, ueId common.Supi, _ string) {
	raw, err := h.store.GetSmData(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no sm-data for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// CreateSmData implements TS 29.505 §5.2.5 — provision (upsert) the SM
// subscription data. The body (a SessionManagementSubscriptionData
// array) is persisted as opaque JSON.
func (h *Handlers) CreateSmData(w http.ResponseWriter, r *http.Request, ueId common.Supi, _ string) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	if len(raw) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "empty body")
		return
	}
	if err := h.store.PutSmData(r.Context(), ueId, raw); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
