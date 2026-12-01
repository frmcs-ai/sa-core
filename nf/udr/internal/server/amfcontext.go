// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"errors"
	"io"
	"net/http"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

// QueryAmfContext3gpp implements TS 29.505 §5.2.10 — read the stored
// AMF (3GPP access) registration context for a SUPI. The stored JSON is
// forwarded verbatim.
func (h *Handlers) QueryAmfContext3gpp(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	raw, err := h.store.GetAmfContext(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no amf context for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// CreateAmfContext3gpp implements TS 29.505 §5.2.10 — store (upsert)
// the AMF registration context. The body is persisted as opaque JSON.
func (h *Handlers) CreateAmfContext3gpp(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	if len(raw) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "empty body")
		return
	}
	if err := h.store.PutAmfContext(r.Context(), ueId, raw); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// DeleteAmfContext3gpp implements TS 29.505 §5.2.10 — remove the AMF
// registration context. Idempotent.
func (h *Handlers) DeleteAmfContext3gpp(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	if err := h.store.DeleteAmfContext(r.Context(), ueId); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
