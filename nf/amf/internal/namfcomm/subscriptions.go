// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file implements the AMF's Namf_Communication N1/N2 message
// subscription lifecycle (TS 29.518 §5.2.2.3.3 Subscribe, §5.2.2.3.4
// UnSubscribe). Subscriptions live in UDSF (realm=amf,
// storage=n1n2-subs) so any AMF replica serves the Unsubscribe for a
// subscription a killed peer created.
package namfcomm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF realm/storage for N1/N2 message subscriptions.
const (
	subRealm   = "amf"
	subStorage = "n1n2-subs"
)

// N1N2Subscription is the UDSF-persisted N1/N2 message subscription.
type N1N2Subscription struct {
	UEContextID string                               `json:"ueContextId"`
	Data        gen.UeN1N2InfoSubscriptionCreateData `json:"data"`
	Created     time.Time                            `json:"created"`
}

// N1N2MessageSubscribe implements TS 29.518 §5.2.2.3.3.
func (h *Handlers) N1N2MessageSubscribe(w http.ResponseWriter, r *http.Request) {
	ueCtxID := chi.URLParam(r, "ueContextId")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "read body: "+err.Error())
		return
	}
	var data gen.UeN1N2InfoSubscriptionCreateData
	if err := json.Unmarshal(body, &data); err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "UeN1N2InfoSubscriptionCreateData decode: "+err.Error())
		return
	}

	id := uuid.NewString()
	rec, err := json.Marshal(N1N2Subscription{UEContextID: ueCtxID, Data: data, Created: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "encode subscription: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), subRealm, subStorage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "persist subscription: "+err.Error())
		return
	}
	h.logger.Info("namfcomm: N1N2 message subscription created", "ueContextId", ueCtxID, "subscriptionId", id)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", fmt.Sprintf("%s/namf-comm/v1/ue-contexts/%s/n1-n2-messages/subscriptions/%s",
		apiRoot(r), ueCtxID, id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(data)
}

// N1N2MessageUnSubscribe implements TS 29.518 §5.2.2.3.4.
func (h *Handlers) N1N2MessageUnSubscribe(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "subscriptionId")
	if _, err := h.st.GetRecord(r.Context(), subRealm, subStorage, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "unknown subscriptionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "read subscription: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), subRealm, subStorage, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "delete subscription: "+err.Error())
		return
	}
	h.logger.Info("namfcomm: N1N2 message subscription deleted", "subscriptionId", id)
	w.WriteHeader(http.StatusNoContent)
}

func apiRoot(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
