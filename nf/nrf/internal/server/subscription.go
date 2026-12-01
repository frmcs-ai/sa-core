// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// subscription.go — Nnrf_NFManagement NFStatusSubscribe/Unsubscribe
// (TS 29.510 §5.2.2.5) plus the NFStatusNotify delivery
// (§5.2.2.6) fired on register / deregister / profile-change.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/store"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// notifyClient is the HTTP client used to POST NotificationData to
// subscribers. Short timeout — a slow subscriber must not stall the
// register/deregister path (delivery is best-effort, fire-and-forget).
var notifyClient = &http.Client{Timeout: config.OperatorDuration("HTTP_NOTIFY_TIMEOUT")}

// NotificationEventType — TS 29.510 §6.1.6.3.5. Defined here (not in
// the generated package) because the schema is only referenced by the
// NRF's outbound callback, which the SBI generator prunes as
// unreachable from any served operation.
type NotificationEventType string

const (
	nfRegistered     NotificationEventType = "NF_REGISTERED"
	nfDeregistered   NotificationEventType = "NF_DEREGISTERED"
	nfProfileChanged NotificationEventType = "NF_PROFILE_CHANGED"
)

// NotificationData — TS 29.510 §6.1.6.2.17, the NFStatusNotify body.
type NotificationData struct {
	Event         NotificationEventType `json:"event"`
	NfInstanceUri string                `json:"nfInstanceUri"`
	NfProfile     *gen.NFProfile        `json:"nfProfile,omitempty"`
}

// CreateSubscription implements TS 29.510 §5.2.2.5.2 (NFStatusSubscribe).
func (h *Handlers) CreateSubscription(w http.ResponseWriter, r *http.Request) {
	var sd gen.SubscriptionData
	if err := json.NewDecoder(r.Body).Decode(&sd); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode SubscriptionData: "+err.Error())
		return
	}
	if sd.NfStatusNotificationUri == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "nfStatusNotificationUri is mandatory")
		return
	}
	sub := store.Subscription{
		ID:              uuid.New(),
		NotificationURI: sd.NfStatusNotificationUri,
	}
	if sd.ReqNfType != nil {
		sub.ReqNfType = string(*sd.ReqNfType)
	}
	if sd.ValidityTime != nil {
		sub.ValidityTime = sd.ValidityTime
	}
	if err := h.store.PutSubscription(r.Context(), &sub); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist subscription: "+err.Error())
		return
	}
	resp := store.SubscriptionToData(&sub)
	w.Header().Set("Location", "/nnrf-nfm/v1/subscriptions/"+sub.ID.String())
	h.writeJSON(w, http.StatusCreated, &resp)
}

// RemoveSubscription implements TS 29.510 §5.2.2.5.4 (NFStatusUnsubscribe).
func (h *Handlers) RemoveSubscription(w http.ResponseWriter, r *http.Request, subscriptionID string) {
	id, err := uuid.Parse(subscriptionID)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "invalid subscriptionId: "+err.Error())
		return
	}
	switch err := h.store.DeleteSubscription(r.Context(), id); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case err == store.ErrNotFound:
		h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown subscriptionId "+subscriptionID)
	default:
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
	}
}

// notify fires NFStatusNotify (TS 29.510 §5.2.2.6) for one NF event to
// every matching subscriber. Best-effort and asynchronous: it snapshots
// the subscriber list synchronously (so a subsequent deregister of the
// NF still finds the row), then delivers in the background with a
// detached context so the register/deregister response isn't blocked.
func (h *Handlers) notify(nfType string, event NotificationEventType, profile *gen.NFProfile) {
	subs, err := h.store.SubscribersFor(context.Background(), nfType)
	if err != nil {
		h.logger.Warn("nrf: load subscribers for notify failed", "nfType", nfType, "err", err)
		return
	}
	if len(subs) == 0 {
		return
	}
	nfInstanceURI := "/nnrf-nfm/v1/nf-instances/" + uuid.UUID(profile.NfInstanceId).String()
	data := NotificationData{
		Event:         event,
		NfInstanceUri: nfInstanceURI,
	}
	// NF_DEREGISTERED carries no profile body (the NF is gone).
	if event != nfDeregistered {
		data.NfProfile = profile
	}
	body, err := json.Marshal(data)
	if err != nil {
		h.logger.Warn("nrf: marshal NotificationData failed", "err", err)
		return
	}
	for _, sub := range subs {
		go h.deliverNotification(sub.NotificationURI, body, event)
	}
}

func (h *Handlers) deliverNotification(uri string, body []byte, event NotificationEventType) {
	ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("HTTP_NOTIFY_TIMEOUT"))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		h.logger.Warn("nrf: build notification request failed", "uri", uri, "err", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := notifyClient.Do(req)
	if err != nil {
		h.logger.Warn("nrf: notification delivery failed", "uri", uri, "event", string(event), "err", err)
		return
	}
	_ = resp.Body.Close()
	h.logger.Info("nrf: NFStatusNotify delivered", "uri", uri, "event", string(event), "status", resp.StatusCode)
}
