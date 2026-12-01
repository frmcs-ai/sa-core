// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Nnwdaf_EventsSubscription_Notify (TS 29.520 §4.2.2.4): whenever the
// AnLF computes a fresh analytic, the persisted subscriptions are
// matched on the analytics event and each subscriber receives an HTTP
// POST on its notificationURI with an
// NnwdafEventsSubscriptionNotification body (§5.1.6.2.4). Delivery is
// best-effort (§4.2.2.4.2 expects a 204 from the consumer): a failed
// delivery is logged and retried implicitly on the next fresh
// computation — the subscription itself is never dropped by a delivery
// failure, and a failure never affects the analytics response.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	ai "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_analyticsinfo"
	es "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_eventssubscription"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// storageSubIndex holds the single index record listing the IDs of all
// live event subscriptions, so any replica can enumerate them for the
// notification fan-out with only the platform/state Get/Put/Delete
// surface. Maintained read-modify-write on Subscribe/Unsubscribe: like
// the DCCF collected-data window, a cross-replica race can lose one
// index update; the subscription record itself is authoritative
// (Unsubscribe by ID always works), so the worst case is a subscriber
// missing notifications — best-effort delivery per §4.2.2.4.2.
const (
	storageSubIndex = "event-sub-index"
	indexRecordID   = "all"
)

// subIndex is the UDSF-persisted list of subscription IDs.
type subIndex struct {
	IDs []string `json:"ids"`
}

// notifyTimeout bounds one notification fan-out round.
var notifyTimeout = config.OperatorDuration("NWDAF_NOTIFY_TIMEOUT")

// indexAdd registers a subscription ID in the fan-out index.
func (h *Handlers) indexAdd(ctx context.Context, id string) error {
	idx := h.readIndex(ctx)
	for _, cur := range idx.IDs {
		if cur == id {
			return nil
		}
	}
	idx.IDs = append(idx.IDs, id)
	return h.writeIndex(ctx, idx)
}

// indexRemove drops a subscription ID from the fan-out index.
func (h *Handlers) indexRemove(ctx context.Context, id string) error {
	idx := h.readIndex(ctx)
	out := idx.IDs[:0]
	for _, cur := range idx.IDs {
		if cur != id {
			out = append(out, cur)
		}
	}
	idx.IDs = out
	return h.writeIndex(ctx, idx)
}

func (h *Handlers) readIndex(ctx context.Context) subIndex {
	rec, err := h.st.GetRecord(ctx, realm, storageSubIndex, indexRecordID)
	if err != nil {
		return subIndex{}
	}
	var idx subIndex
	if json.Unmarshal(rec.Body, &idx) != nil {
		return subIndex{}
	}
	return idx
}

func (h *Handlers) writeIndex(ctx context.Context, idx subIndex) error {
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	return h.st.PutRecord(ctx, realm, storageSubIndex, indexRecordID, state.Record{
		Body:        raw,
		ContentType: "application/json",
	})
}

// notifyEvent fans a freshly computed analytic out to every persisted
// subscription for that event (TS 29.520 §4.2.2.4). It runs
// asynchronously on its own context so a slow or failing subscriber
// never delays or fails the analytics response that triggered it.
// snssaiRaw carries the query's S-NSSAI ("sst" or "sst-sd") for
// SLICE_LOAD_LEVEL notifications; subject is the NF type for NF_LOAD.
func (h *Handlers) notifyEvent(event, subject, snssaiRaw string, data ai.AnalyticsData, samples []telemetry.LoadSample) {
	if !es.NwdafEvent(event).Valid() || subject == "" {
		// Only subscribable analytics events (the NwdafEvent enum) are
		// notified, and only subject-scoped computations carry a
		// spec-shaped payload (NfLoadLevelInformation needs the NF type,
		// SliceLoadLevelInformation the S-NSSAI).
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
		defer cancel()
		h.fanOut(ctx, event, subject, snssaiRaw, data, samples)
	}()
}

// fanOut is the synchronous body of notifyEvent (separated for tests).
func (h *Handlers) fanOut(ctx context.Context, event, subject, snssaiRaw string, data ai.AnalyticsData, samples []telemetry.LoadSample) {
	idx := h.readIndex(ctx)
	for _, id := range idx.IDs {
		rec, err := h.st.GetRecord(ctx, realm, storage, id)
		if err != nil {
			if !errors.Is(err, state.ErrNotFound) {
				h.logger.Warn("nwdaf: notify: read subscription failed", "subscriptionId", id, "err", err)
			}
			continue // stale index entry (unsubscribed) — skip
		}
		var sub Subscription
		if err := json.Unmarshal(rec.Body, &sub); err != nil {
			h.logger.Warn("nwdaf: notify: decode subscription failed", "subscriptionId", id, "err", err)
			continue
		}
		if !subscriptionMatches(sub.Sub, event) {
			continue
		}
		notif := buildNotification(id, event, subject, snssaiRaw, data, samples)
		if err := h.deliver(ctx, sub.Sub.NotificationURI, notif); err != nil {
			// Best-effort (§4.2.2.4.2): log and keep the subscription —
			// the next fresh computation retries. The narrowed
			// subscription model has no failure bookkeeping, so no
			// drop-after-N policy is applied.
			h.logger.Warn("nwdaf: notify delivery failed",
				"subscriptionId", id, "event", event, "uri", sub.Sub.NotificationURI, "err", err)
			continue
		}
		h.logger.Info("nwdaf: notified subscriber",
			"subscriptionId", id, "event", event, "subject", subject)
	}
}

// subscriptionMatches reports whether the subscription asks for
// event-triggered notification of the analytics event. The narrowed
// subscription model (EventSubscription, TS 29.520 §5.1.6.2.3)
// carries no nfInstanceIds filter, so the event is the whole match —
// but a PERIODIC event subscription (§5.1.6.3.3) is reported on its
// repetitionPeriod timer (periodic.go), not by this
// computation-triggered fan-out; only THRESHOLD (the default when
// notificationMethod is omitted, §5.1.6.2.3 NOTE 2) matches here.
func subscriptionMatches(sub es.NnwdafEventsSubscription, event string) bool {
	for _, evs := range sub.EventSubscriptions {
		if string(evs.Event) != event {
			continue
		}
		if evs.NotificationMethod != nil && *evs.NotificationMethod == es.PERIODIC {
			continue
		}
		return true
	}
	return false
}

// buildNotification assembles the NnwdafEventsSubscriptionNotification
// (TS 29.520 §5.1.6.2.4) for one subscriber, wrapping a single
// buildEventNotification.
func buildNotification(subID, event, subject, snssaiRaw string, data ai.AnalyticsData, samples []telemetry.LoadSample) es.NnwdafEventsSubscriptionNotification {
	evs := []es.EventNotification{buildEventNotification(event, subject, snssaiRaw, data, samples)}
	return es.NnwdafEventsSubscriptionNotification{
		SubscriptionId:     subID,
		EventNotifications: &evs,
	}
}

// buildEventNotification assembles one EventNotification (TS 29.520
// §5.1.6.2.5) with nfLoadLevelInfos for NF_LOAD (§4.2.2.4.2 i) or
// sliceLoadLevelInfo for SLICE_LOAD_LEVEL (§4.2.2.4.2 b). Shared by
// the computation-triggered fan-out and the periodic fire
// (periodic.go).
func buildEventNotification(event, subject, snssaiRaw string, data ai.AnalyticsData, samples []telemetry.LoadSample) es.EventNotification {
	ev := es.EventNotification{
		Event:        es.NwdafEvent(event),
		Start:        data.Start,
		Expiry:       data.Expiry,
		TimeStampGen: data.TimeStampGen,
	}
	load := 0
	if data.LoadLevel != nil {
		load = *data.LoadLevel
	}
	switch es.NwdafEvent(event) {
	case es.NFLOAD:
		info := es.NfLoadLevelInformation{
			NfType:             subject,
			NfLoadLevelAverage: &load,
			Confidence:         data.Confidence,
		}
		// The spec marks nfInstanceId "M" (§5.1.6.2.31); this analytic
		// aggregates per NF type, so a reporting instance is attached
		// when the collected samples carry one (narrowed model).
		if inst := latestInstanceID(samples); inst != uuid.Nil {
			id := common.NfInstanceId(inst)
			info.NfInstanceId = &id
		}
		ev.NfLoadLevelInfos = &[]es.NfLoadLevelInformation{info}
	case es.SLICELOADLEVEL:
		ev.SliceLoadLevelInfo = &es.SliceLoadLevelInformation{
			LoadLevelInformation: load,
			Snssais:              []common.Snssai{parseSnssai(snssaiRaw)},
		}
	}
	return ev
}

// deliver POSTs the notification to the subscriber's notificationURI
// and expects a 2xx (the spec's 204, §4.2.2.4.2).
func (h *Handlers) deliver(ctx context.Context, uri string, notif es.NnwdafEventsSubscriptionNotification) error {
	raw, err := json.Marshal(notif)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.notify.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("subscriber returned status " + strconv.Itoa(resp.StatusCode))
	}
	return nil
}

// latestInstanceID returns the most recent parseable NF instance UUID
// in the samples, or uuid.Nil.
func latestInstanceID(samples []telemetry.LoadSample) uuid.UUID {
	for i := len(samples) - 1; i >= 0; i-- {
		if samples[i].NFInstanceID == "" {
			continue
		}
		if u, err := uuid.Parse(samples[i].NFInstanceID); err == nil {
			return u
		}
	}
	return uuid.Nil
}

// parseSnssai turns the query's S-NSSAI ("sst" or "sst-sd", e.g.
// "1-000001") into the common Snssai (TS 29.571 §5.4.2).
func parseSnssai(s string) common.Snssai {
	sstStr, sd, hasSD := strings.Cut(s, "-")
	sst, _ := strconv.Atoi(sstStr)
	out := common.Snssai{Sst: sst}
	if hasSD && sd != "" {
		out.Sd = &sd
	}
	return out
}
