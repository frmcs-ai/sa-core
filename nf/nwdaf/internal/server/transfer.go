// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Analytics subscription transfer (Nnwdaf_EventsSubscription_Transfer,
// TS 29.520 §4.2.2.5): an NF service consumer — in the spec's flows
// typically the *source NWDAF* — asks this NWDAF (the target) to take
// over analytics subscription(s). Two resources carry it:
//
//   - "NWDAF Event Subscription Transfers" (§5.1.3.4):
//     POST /transfers with an AnalyticsSubscriptionsTransfer
//     (§5.1.6.2.40). transReqType PREPARE (§5.1.6.3.17) persists an
//     Individual NWDAF Event Subscription Transfer resource in UDSF
//     and answers 201+Location (§4.2.2.5.2); transReqType TRANSFER
//     executes immediately and answers 204.
//   - "Individual NWDAF Event Subscription Transfer" (§5.1.3.5):
//     PUT /transfers/{transferId} updates the prepared request
//     (PREPARE) or executes-and-removes it (TRANSFER), 204 either way
//     (§4.2.2.5.3); DELETE cancels it, 204 (§4.2.2.5.4).
//
// "Executing" a transfer means this NWDAF adopts each nwdafEvSub as a
// live Individual NWDAF Event Subscription — same UDSF record, fan-out
// index entry and (when PERIODIC) repetition-period timer as a direct
// Subscribe — and then, when the nwdafEvSub carries prevSub
// (§5.1.6.2.68), announces the takeover to the analytics consumer at
// the subscription's notificationURI with the transfer form of the
// notification (oldSubscriptionId + resourceUri, §5.1.6.2.4 NOTE 1);
// without prevSub the old subscription id is unknown and the
// announcement is skipped with a log line.
//
// Narrowings (honest): the PartialAnalyticsSubTransfer feature is not
// supported, so a request is accepted or rejected whole (no
// failTransEventReports) and the PUT/POST always take the
// spec's 204-branches; the TS 29.552 §5.4.2/§5.4.3 data-collection
// coordination behind prepare/execute is out of scope (this NWDAF's
// collect-once DCCF fabric needs no per-subscription re-pointing); all
// subsTransInfos in one request must share one transReqType (the spec
// procedures describe the request by a single "transReqType" value).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	es "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_eventssubscription"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// TransferRecord is the UDSF-persisted Individual NWDAF Event
// Subscription Transfer resource (TS 29.520 §5.1.3.5).
type TransferRecord struct {
	Transfer es.AnalyticsSubscriptionsTransfer `json:"transfer"`
	Created  time.Time                         `json:"created"`
}

// decodeTransfer reads and validates an AnalyticsSubscriptionsTransfer
// (TS 29.520 §5.1.6.2.40/§5.1.6.2.41: subsTransInfos with mandatory
// transReqType, nwdafEvSub — which shall contain notificationURI — and
// consumerId). Writes the problem response itself on failure; the
// returned TransferRequestType is the request's uniform type.
func (h *Handlers) decodeTransfer(w http.ResponseWriter, r *http.Request) (es.AnalyticsSubscriptionsTransfer, es.TransferRequestType, bool) {
	var tr es.AnalyticsSubscriptionsTransfer
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return tr, "", false
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "AnalyticsSubscriptionsTransfer decode: "+err.Error())
		return tr, "", false
	}
	if len(tr.SubsTransInfos) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "subsTransInfos is mandatory")
		return tr, "", false
	}
	reqType := tr.SubsTransInfos[0].TransReqType
	for _, info := range tr.SubsTransInfos {
		if !info.TransReqType.Valid() {
			h.writeProblem(w, http.StatusBadRequest, causeBadParam,
				"unknown TransferRequestType "+string(info.TransReqType))
			return tr, "", false
		}
		if info.TransReqType != reqType {
			h.writeProblem(w, http.StatusBadRequest, causeBadParam,
				"mixed transReqType values in one transfer request are not supported (narrowed model)")
			return tr, "", false
		}
		if info.ConsumerId == uuid.Nil {
			h.writeProblem(w, http.StatusBadRequest, causeBadParam, "consumerId is mandatory")
			return tr, "", false
		}
		if msg := validateSubscription(info.NwdafEvSub); msg != "" {
			h.writeProblem(w, http.StatusBadRequest, causeBadParam, "nwdafEvSub: "+msg)
			return tr, "", false
		}
	}
	return tr, reqType, true
}

// CreateTransfer implements TS 29.520 §4.2.2.5.2 (creation of a
// request for analytics subscription transfer) on the "NWDAF Event
// Subscription Transfers" resource (§5.1.3.4): PREPARE persists an
// Individual NWDAF Event Subscription Transfer resource (201 +
// Location), TRANSFER executes the transfer (204).
func (h *Handlers) CreateTransfer(w http.ResponseWriter, r *http.Request) {
	tr, reqType, ok := h.decodeTransfer(w, r)
	if !ok {
		return
	}

	if reqType == es.TRANSFER {
		h.executeTransfer(r.Context(), apiRoot(r), tr)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// PREPARE — create the Individual resource.
	id := uuid.NewString()
	if err := h.putTransfer(r.Context(), id, tr); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	h.logger.Info("nwdaf: analytics subscription transfer prepared",
		"transferId", id, "subscriptions", len(tr.SubsTransInfos))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/nnwdaf-eventssubscription/v1/transfers/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(tr)
}

// UpdateTransfer implements TS 29.520 §4.2.2.5.3 (update of a request
// for analytics subscription transfer): PREPARE replaces the stored
// Individual NWDAF Event Subscription Transfer resource; TRANSFER
// executes the transfer and removes the resource. Both answer 204 —
// the 200-with-body branch belongs to the unsupported
// PartialAnalyticsSubTransfer feature.
func (h *Handlers) UpdateTransfer(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "transferId")
	if _, err := h.st.GetRecord(r.Context(), realm, storageTransfers, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown transferId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read transfer: "+err.Error())
		return
	}
	tr, reqType, ok := h.decodeTransfer(w, r)
	if !ok {
		return
	}

	if reqType == es.TRANSFER {
		h.executeTransfer(r.Context(), apiRoot(r), tr)
		if err := h.st.DeleteRecord(r.Context(), realm, storageTransfers, id); err != nil && !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("nwdaf: remove executed transfer resource failed", "transferId", id, "err", err)
		}
		h.logger.Info("nwdaf: analytics subscription transfer executed (via update)", "transferId", id)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if err := h.putTransfer(r.Context(), id, tr); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	h.logger.Info("nwdaf: analytics subscription transfer updated",
		"transferId", id, "subscriptions", len(tr.SubsTransInfos))
	w.WriteHeader(http.StatusNoContent)
}

// DeleteTransfer implements TS 29.520 §4.2.2.5.4 (cancel a request for
// analytics subscription transfer): the Individual NWDAF Event
// Subscription Transfer resource is removed, 204. Nothing else to tear
// down — preparation holds no data-collection state here (the spec's
// "delete any analytics data that is no longer needed" concerns the
// TS 29.552 coordination this NWDAF's collect-once fabric replaces).
func (h *Handlers) DeleteTransfer(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "transferId")
	if _, err := h.st.GetRecord(r.Context(), realm, storageTransfers, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown transferId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read transfer: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storageTransfers, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete transfer: "+err.Error())
		return
	}
	h.logger.Info("nwdaf: analytics subscription transfer cancelled", "transferId", id)
	w.WriteHeader(http.StatusNoContent)
}

// putTransfer persists the Individual NWDAF Event Subscription
// Transfer resource in UDSF (any replica can serve the later
// PUT/DELETE — the repo's hinge pattern).
func (h *Handlers) putTransfer(ctx context.Context, id string, tr es.AnalyticsSubscriptionsTransfer) error {
	rec, err := json.Marshal(TransferRecord{Transfer: tr, Created: time.Now().UTC()})
	if err != nil {
		return fmt.Errorf("encode transfer: %w", err)
	}
	if err := h.st.PutRecord(ctx, realm, storageTransfers, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		return fmt.Errorf("persist transfer: %w", err)
	}
	return nil
}

// executeTransfer adopts every transferred subscription (TS 29.520
// §4.2.2.5.2, transReqType TRANSFER): each nwdafEvSub becomes a live
// Individual NWDAF Event Subscription on this NWDAF (UDSF record +
// fan-out index + periodic timer), and the consumer is informed of the
// new subscription with the transfer-form notification
// (oldSubscriptionId + resourceUri, §5.1.6.2.4) when prevSub names the
// old one. Adoption failures are logged per subscription and do not
// fail the others — the transfer response stays the spec's 204 and a
// consumer whose subscription was not adopted simply re-subscribes
// (best-effort posture, matching the notify path).
func (h *Handlers) executeTransfer(ctx context.Context, root string, tr es.AnalyticsSubscriptionsTransfer) {
	for _, info := range tr.SubsTransInfos {
		id, err := h.storeSubscription(ctx, info.NwdafEvSub)
		if err != nil {
			h.logger.Warn("nwdaf: transfer: adopt subscription failed",
				"consumerId", info.ConsumerId, "err", err)
			continue
		}
		h.logger.Info("nwdaf: transfer: subscription adopted",
			"subscriptionId", id, "consumerId", info.ConsumerId,
			"events", len(info.NwdafEvSub.EventSubscriptions))

		if info.NwdafEvSub.PrevSub == nil {
			h.logger.Info("nwdaf: transfer: no prevSub — transfer notification skipped (consumer not informed of the new subscriptionId)",
				"subscriptionId", id)
			continue
		}
		old := info.NwdafEvSub.PrevSub.SubscriptionId
		uri := fmt.Sprintf("%s/nnwdaf-eventssubscription/v1/subscriptions/%s", root, id)
		notif := es.NnwdafEventsSubscriptionNotification{
			SubscriptionId:    id, // last segment of resourceUri, §5.1.6.2.4 NOTE 2
			OldSubscriptionId: &old,
			ResourceUri:       &uri,
		}
		notificationURI := string(info.NwdafEvSub.NotificationURI)
		go func(id string) {
			nctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
			defer cancel()
			if err := h.deliver(nctx, notificationURI, notif); err != nil {
				// Best-effort like every notification: the adopted
				// subscription stands either way.
				h.logger.Warn("nwdaf: transfer notification delivery failed",
					"subscriptionId", id, "uri", notificationURI, "err", err)
				return
			}
			h.logger.Info("nwdaf: transfer notification delivered",
				"subscriptionId", id, "oldSubscriptionId", old)
		}(id)
	}
}
