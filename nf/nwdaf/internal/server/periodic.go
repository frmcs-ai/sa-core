// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Periodic notifications (TS 29.520 §5.1.6.2.3 / §5.1.6.3.3): when an
// EventSubscription selects the notification method "PERIODIC", the
// NWDAF notifies the consumer every repetitionPeriod seconds — not
// only when a GetAnalytics cache miss happens to recompute. The
// firing is durable, not pod-local: a persistent timer
// (entityKey=subscriptionId, ID="rep-period") lives on the
// etcd-backed platform/scheduler wheel, fires on the leader pod, and
// survives any NWDAF replica kill — the same posture as the NRF
// heart-beat supervision and the SMSF SM timers. Each fire re-loads
// the subscription from UDSF (the source of truth; a deleted
// subscription makes the fire a stale no-op), computes/fetches the
// current analytics through the exact GetAnalytics compute path
// (analyticsFor), delivers one notification, and re-arms.
//
// Narrowings (honest): PERIODIC is accepted for the events this NWDAF
// computes and notifies — NF_LOAD and SLICE_LOAD_LEVEL — and the
// periodic EventSubscription must carry its compute subject (nfTypes
// for NF_LOAD, snssais for SLICE_LOAD_LEVEL, both §5.1.6.2.3), since
// unlike GetAnalytics there is no query string to name it. One timer
// serves the whole subscription: with several PERIODIC events the
// shortest repetitionPeriod drives the fire and every periodic event
// is reported in that one notification (§5.1.6.2.4 carries an
// eventNotifications array). The extraReportReq offsetPeriod and the
// evtReq/ReportingInformation override (§4.2.2.2.2 NOTE 1) are out of
// scope with the rest of the extraReportReq model.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	es "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_eventssubscription"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// TimerIDRepPeriod is the persistent timer identity for the
// repetition-period fire; the entityKey is the subscriptionId, so Arm
// on the same pair replaces the previous timer atomically.
const TimerIDRepPeriod = "rep-period"

// EventRepPeriodDue is the scheduler event type carried by the
// repetition-period timer (the only event in the NWDAF's scheduler
// prefix; kept explicit so a future timer can share the space).
const EventRepPeriodDue = 1

// minRepetitionPeriod is the floor applied to a consumer-proposed
// repetitionPeriod before arming. TS 29.520 only types the attribute
// as DurationSec with no lower bound; this is a documented operational
// choice — deliberately NOT an infra/timers constant — protecting etcd
// (and the subscribers) from pathological sub-10s re-arm churn.
var minRepetitionPeriod = config.OperatorDuration("NWDAF_MIN_REPETITION_PERIOD")

// Scheduler is the narrow platform/scheduler surface the periodic
// notifications need. Nil on the Handlers ⇒ periodic firing disabled
// (subscriptions are still accepted; event-triggered fan-out is
// unaffected).
type Scheduler interface {
	Arm(ctx context.Context, entityKey string, op fsm.TimerOp) error
	Cancel(ctx context.Context, entityKey, timerID string) error
}

// WithScheduler wires the persistent timer wheel for periodic
// notifications. Returns the receiver for chaining.
func (h *Handlers) WithScheduler(s Scheduler) *Handlers {
	h.sched = s
	return h
}

// validatePeriodic enforces the periodic-reporting rules on one
// EventSubscription: a known NotificationMethod; for PERIODIC a
// repetitionPeriod ("Shall be supplied for notification method
// PERIODIC", §5.1.6.2.3), an event this NWDAF periodically computes
// (NF_LOAD / SLICE_LOAD_LEVEL — narrowed), and the event's compute
// subject. Returns "" when valid.
func validatePeriodic(evs es.EventSubscription) string {
	if evs.NotificationMethod != nil && !evs.NotificationMethod.Valid() {
		return "unknown NotificationMethod " + string(*evs.NotificationMethod)
	}
	if evs.NotificationMethod == nil || *evs.NotificationMethod != es.PERIODIC {
		return "" // THRESHOLD (default, §5.1.6.2.3 NOTE 2) — event-triggered
	}
	if evs.RepetitionPeriod == nil || *evs.RepetitionPeriod <= 0 {
		return "repetitionPeriod is mandatory for notificationMethod PERIODIC"
	}
	switch evs.Event {
	case es.NFLOAD:
		if evs.NfTypes == nil || len(*evs.NfTypes) == 0 {
			return "nfTypes is required for a PERIODIC NF_LOAD subscription (narrowed model: the periodic computation needs its subject)"
		}
	case es.SLICELOADLEVEL:
		if evs.Snssais == nil || len(*evs.Snssais) == 0 {
			return "snssais is required for a PERIODIC SLICE_LOAD_LEVEL subscription (narrowed model: the periodic computation needs its subject)"
		}
	default:
		return "notificationMethod PERIODIC is supported for NF_LOAD and SLICE_LOAD_LEVEL only (narrowed model)"
	}
	return ""
}

// periodicInterval derives the subscription's timer interval: the
// shortest repetitionPeriod over its PERIODIC events, floored at
// minRepetitionPeriod. ok=false when nothing is PERIODIC.
func periodicInterval(sub es.NnwdafEventsSubscription) (time.Duration, bool) {
	best := time.Duration(0)
	for _, evs := range sub.EventSubscriptions {
		if evs.NotificationMethod == nil || *evs.NotificationMethod != es.PERIODIC || evs.RepetitionPeriod == nil {
			continue
		}
		d := time.Duration(*evs.RepetitionPeriod) * time.Second
		if best == 0 || d < best {
			best = d
		}
	}
	if best == 0 {
		return 0, false
	}
	if best < minRepetitionPeriod {
		best = minRepetitionPeriod
	}
	return best, true
}

// armPeriodic arms (or replaces) the subscription's repetition-period
// timer. Best-effort like the fan-out index: a scheduler failure must
// not fail the SBI operation, so it is logged and the subscription
// stands — the consumer still gets event-triggered notifications.
// No-op for non-periodic subscriptions or when no scheduler is wired.
func (h *Handlers) armPeriodic(ctx context.Context, id string, sub es.NnwdafEventsSubscription) {
	period, ok := periodicInterval(sub)
	if !ok {
		return
	}
	if h.sched == nil {
		h.logger.Warn("nwdaf: periodic subscription accepted but periodic notifications are disabled (no scheduler)",
			"subscriptionId", id)
		return
	}
	op := fsm.TimerOp{ID: TimerIDRepPeriod, After: period, OnFire: fsm.Event{Type: EventRepPeriodDue}}
	if err := h.sched.Arm(ctx, id, op); err != nil {
		h.logger.Warn("nwdaf: arm repetition-period timer failed", "subscriptionId", id, "err", err)
		return
	}
	h.logger.Info("nwdaf: repetition-period timer armed", "subscriptionId", id, "period", period)
}

// cancelPeriodic drops the subscription's repetition-period timer.
// Best-effort; no-op without a scheduler (nothing was ever armed).
func (h *Handlers) cancelPeriodic(ctx context.Context, id string) {
	if h.sched == nil {
		return
	}
	if err := h.sched.Cancel(ctx, id, TimerIDRepPeriod); err != nil {
		h.logger.Warn("nwdaf: cancel repetition-period timer failed", "subscriptionId", id, "err", err)
	}
}

// HandlePeriodicFire is the scheduler OnFire callback (runs on the
// leader pod). The UDSF subscription record decides: gone ⇒ the fire
// is stale (unsubscribed on another replica after the timer was
// persisted) and nothing is re-armed; otherwise the current analytics
// for every PERIODIC event are computed/fetched via the GetAnalytics
// compute path, one notification is delivered (best-effort — a failed
// delivery is logged, the subscription survives, the next fire
// retries, §4.2.2.4.2), and the timer is re-armed.
func (h *Handlers) HandlePeriodicFire(ctx context.Context, entityKey string, _ fsm.Event) {
	id := entityKey
	rec, err := h.st.GetRecord(ctx, realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.logger.Info("nwdaf: stale repetition-period fire — subscription gone", "subscriptionId", id)
			h.cancelPeriodic(ctx, id) // defensive; the fired timer is already consumed
			return
		}
		// Transient UDSF failure: keep the timer alive so periodic
		// reporting resumes once the store answers again.
		h.logger.Warn("nwdaf: periodic fire: read subscription failed — re-arming", "subscriptionId", id, "err", err)
		h.rearmPeriodic(ctx, id, minRepetitionPeriod)
		return
	}
	var sub Subscription
	if err := json.Unmarshal(rec.Body, &sub); err != nil {
		h.logger.Error("nwdaf: periodic fire: decode subscription failed", "subscriptionId", id, "err", err)
		return
	}
	period, ok := periodicInterval(sub.Sub)
	if !ok {
		// Updated to non-periodic after the timer was armed — stale.
		h.logger.Info("nwdaf: stale repetition-period fire — subscription no longer periodic", "subscriptionId", id)
		return
	}

	var evNotifs []es.EventNotification
	for _, evs := range sub.Sub.EventSubscriptions {
		if evs.NotificationMethod == nil || *evs.NotificationMethod != es.PERIODIC {
			continue
		}
		subject, snssaiRaw := periodicSubject(evs)
		data, samples, source, fresh, err := h.analyticsFor(ctx, string(evs.Event), subject)
		if err != nil {
			h.logger.Error("nwdaf: periodic analytics unavailable",
				"subscriptionId", id, "event", evs.Event, "subject", subject, "err", err)
			continue
		}
		h.logger.Info("nwdaf: periodic analytics computed",
			"subscriptionId", id, "event", evs.Event, "subject", subject, "source", source, "fresh", fresh)
		evNotifs = append(evNotifs, buildEventNotification(string(evs.Event), subject, snssaiRaw, data, samples))
	}
	if len(evNotifs) > 0 {
		notif := es.NnwdafEventsSubscriptionNotification{
			SubscriptionId:     id,
			EventNotifications: &evNotifs,
		}
		if err := h.deliver(ctx, sub.Sub.NotificationURI, notif); err != nil {
			// Best-effort (§4.2.2.4.2): the subscription survives and
			// the next fire retries.
			h.logger.Warn("nwdaf: periodic notify delivery failed",
				"subscriptionId", id, "uri", sub.Sub.NotificationURI, "err", err)
		} else {
			h.logger.Info("nwdaf: periodic notification delivered",
				"subscriptionId", id, "events", len(evNotifs))
		}
	}

	h.rearmPeriodic(ctx, id, period)
}

// rearmPeriodic re-arms the repetition-period timer after a fire.
func (h *Handlers) rearmPeriodic(ctx context.Context, id string, period time.Duration) {
	if h.sched == nil {
		return
	}
	op := fsm.TimerOp{ID: TimerIDRepPeriod, After: period, OnFire: fsm.Event{Type: EventRepPeriodDue}}
	if err := h.sched.Arm(ctx, id, op); err != nil {
		h.logger.Error("nwdaf: re-arm repetition-period timer failed", "subscriptionId", id, "err", err)
	}
}

// periodicSubject resolves the compute subject of a periodic
// EventSubscription from its §5.1.6.2.3 filters — the first nfType for
// NF_LOAD, the first S-NSSAI for SLICE_LOAD_LEVEL (validatePeriodic
// guarantees presence). snssaiRaw is the "sst[-sd]" form the
// notification builder and telemetry subject keys use.
func periodicSubject(evs es.EventSubscription) (subject, snssaiRaw string) {
	switch evs.Event {
	case es.SLICELOADLEVEL:
		if evs.Snssais != nil && len(*evs.Snssais) > 0 {
			snssaiRaw = formatSnssai((*evs.Snssais)[0])
			subject = telemetry.SliceSubject(snssaiRaw)
		}
	default:
		if evs.NfTypes != nil && len(*evs.NfTypes) > 0 {
			subject = (*evs.NfTypes)[0]
		}
	}
	return subject, snssaiRaw
}

// formatSnssai renders a common Snssai (TS 29.571 §5.4.2) as the
// "sst[-sd]" query form GetAnalytics accepts — the inverse of
// notify.go's parseSnssai.
func formatSnssai(s common.Snssai) string {
	if s.Sd != nil && *s.Sd != "" {
		return fmt.Sprintf("%d-%s", s.Sst, *s.Sd)
	}
	return fmt.Sprintf("%d", s.Sst)
}
