// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the NWDAF's Nnwdaf_EventsSubscription
// (TS 29.520 §4.2.2 Subscribe/Update/Unsubscribe/Notify) and
// Nnwdaf_AnalyticsInfo (TS 29.520 §4.3.2.2 GetAnalytics) handlers.
//
// Event subscriptions are persisted to UDSF (realm=nwdaf) so any
// replica can serve the Unsubscribe — and any replica can run the
// notification fan-out (notify.go): a fresh analytics computation
// matches the persisted subscriptions and POSTs the TS 29.520
// §5.1.6.2.4 notification to each subscriber, best-effort. GetAnalytics
// is a stateless request/response. Without collected data it returns
// the TS 29.520 §6.1 no-analytics ProblemDetails path.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	ai "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_analyticsinfo"
	es "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_eventssubscription"
	mp "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_mlmodelprovision"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// UDSF realm/storage for analytics event subscriptions + ML-model
// provisioning subscriptions (the MTLF role) + analytics subscription
// transfer requests (TS 29.520 §4.2.2.5).
const (
	realm            = "nwdaf"
	storage          = "event-subscriptions"
	storageML        = "mlmodel-subs"
	storageAnalytics = "analytics-cache"
	storageTransfers = "sub-transfers"
)

// StateClient is the narrow platform/state surface the NWDAF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// Subscription is the UDSF-persisted analytics subscription.
type Subscription struct {
	Sub     es.NnwdafEventsSubscription `json:"sub"`
	Created time.Time                   `json:"created"`
}

// MLSubscription is the UDSF-persisted ML-model provisioning
// subscription (MTLF role).
type MLSubscription struct {
	Sub     mp.NwdafMLModelProvSubsc `json:"sub"`
	Created time.Time                `json:"created"`
}

// DataCollector retrieves collected telemetry from the DCCF so the
// AnLF can compute analytics over real data (TS 23.288 §6.2 / §5A.2).
// When nil, GetAnalytics cannot produce load analytics and fails closed.
type DataCollector interface {
	CollectedData(ctx context.Context, subject string) ([]telemetry.LoadSample, error)
}

// AnalyticsStore persists computed analytics into the ADRF
// (Nadrf_DataManagement, implemented by internal/client.ADRF).
// Optional — nil disables analytics-history storage.
type AnalyticsStore interface {
	Store(ctx context.Context, dataSetId, desc, payload string) error
}

// Handlers implements the NWDAF endpoints.
type Handlers struct {
	st        StateClient
	collector DataCollector
	adrf      AnalyticsStore
	sched     Scheduler // periodic notifications (periodic.go); nil ⇒ disabled
	notify    *http.Client
	logger    *slog.Logger
}

// New constructs a Handlers.
func New(st StateClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, notify: &http.Client{Timeout: config.OperatorDuration("HTTP_NOTIFY_TIMEOUT")}, logger: logger}
}

// WithCollector wires the DCCF data collector so NF load analytics
// (TS 23.288 §6.5) are computed from collected samples.
func (h *Handlers) WithCollector(c DataCollector) *Handlers {
	h.collector = c
	return h
}

// WithADRF wires the analytics-history store (Nadrf_DataManagement).
// Returns the receiver for chaining.
func (h *Handlers) WithADRF(a AnalyticsStore) *Handlers {
	h.adrf = a
	return h
}

// Router mounts both NWDAF service base paths under the SBI listener.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Route("/nnwdaf-eventssubscription/v1", func(r chi.Router) {
		r.Post("/subscriptions", h.CreateSubscription)
		r.Put("/subscriptions/{subscriptionId}", h.UpdateSubscription)
		r.Delete("/subscriptions/{subscriptionId}", h.DeleteSubscription)
		// Analytics subscription transfer (TS 29.520 §4.2.2.5) —
		// transfer.go.
		r.Post("/transfers", h.CreateTransfer)
		r.Put("/transfers/{transferId}", h.UpdateTransfer)
		r.Delete("/transfers/{transferId}", h.DeleteTransfer)
	})
	r.Route("/nnwdaf-analyticsinfo/v1", func(r chi.Router) {
		r.Get("/analytics", h.GetAnalytics)
	})
	// MTLF role — ML-model provisioning (TS 29.520 §4.10.2).
	r.Route("/nnwdaf-mlmodelprovision/v1", func(r chi.Router) {
		r.Post("/subscriptions", h.CreateMLSubscription)
		r.Delete("/subscriptions/{subscriptionId}", h.DeleteMLSubscription)
	})
	return r
}

// CreateMLSubscription implements TS 29.520 §4.10.2.2 (MTLF ML-model
// provisioning Subscribe).
func (h *Handlers) CreateMLSubscription(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var sub mp.NwdafMLModelProvSubsc
	if err := json.Unmarshal(body, &sub); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "NwdafMLModelProvSubsc decode: "+err.Error())
		return
	}
	if len(sub.MLEventSubscs) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "mLEventSubscs is mandatory")
		return
	}
	if sub.NotifUri == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "notifUri is mandatory")
		return
	}

	id := uuid.NewString()
	rec, err := json.Marshal(MLSubscription{Sub: sub, Created: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode ML subscription: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storageML, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist ML subscription: "+err.Error())
		return
	}
	h.logger.Info("nwdaf: ML-model provisioning subscription created (MTLF)",
		"subscriptionId", id, "mlEvents", len(sub.MLEventSubscs))

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/nnwdaf-mlmodelprovision/v1/subscriptions/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(sub)
}

// DeleteMLSubscription implements TS 29.520 §4.10.2.4 (MTLF ML-model
// provisioning Unsubscribe).
func (h *Handlers) DeleteMLSubscription(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "subscriptionId")
	if _, err := h.st.GetRecord(r.Context(), realm, storageML, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown subscriptionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read ML subscription: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storageML, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete ML subscription: "+err.Error())
		return
	}
	h.logger.Info("nwdaf: ML-model provisioning subscription deleted (MTLF)", "subscriptionId", id)
	w.WriteHeader(http.StatusNoContent)
}

// validateSubscription checks an NnwdafEventsSubscription against the
// narrowed TS 29.520 §5.1.6.2.2 model (eventSubscriptions and
// notificationURI are mandatory; each event must be a known NwdafEvent,
// §5.1.6.2.3) plus the periodic-reporting rules (periodic.go). Returns
// a human-readable violation, or "" when valid. Shared by the
// subscription CRUD and the transfer operations (§4.2.2.5, where
// nwdafEvSub "shall contain the notificationURI attribute",
// §5.1.6.2.41 NOTE).
func validateSubscription(sub es.NnwdafEventsSubscription) string {
	if len(sub.EventSubscriptions) == 0 {
		return "eventSubscriptions is mandatory"
	}
	if sub.NotificationURI == "" {
		return "notificationURI is mandatory"
	}
	for _, evs := range sub.EventSubscriptions {
		if !evs.Event.Valid() {
			return "unknown NwdafEvent " + string(evs.Event)
		}
		if msg := validatePeriodic(evs); msg != "" {
			return msg
		}
	}
	return ""
}

// decodeSubscription reads and validates an NnwdafEventsSubscription
// request body. Writes the problem response itself on failure.
func (h *Handlers) decodeSubscription(w http.ResponseWriter, r *http.Request) (es.NnwdafEventsSubscription, bool) {
	var sub es.NnwdafEventsSubscription
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return sub, false
	}
	if err := json.Unmarshal(body, &sub); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "NnwdafEventsSubscription decode: "+err.Error())
		return sub, false
	}
	if msg := validateSubscription(sub); msg != "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, msg)
		return sub, false
	}
	return sub, true
}

// storeSubscription persists an already-validated subscription under a
// fresh subscriptionId, registers it in the fan-out index and arms the
// periodic timer when the subscription asks for PERIODIC reporting.
// Shared by Subscribe (§4.2.2.2) and the transfer execution
// (§4.2.2.5.2, where this NWDAF adopts the transferred subscription).
func (h *Handlers) storeSubscription(ctx context.Context, sub es.NnwdafEventsSubscription) (string, error) {
	id := uuid.NewString()
	rec, err := json.Marshal(Subscription{Sub: sub, Created: time.Now().UTC()})
	if err != nil {
		return "", fmt.Errorf("encode subscription: %w", err)
	}
	if err := h.st.PutRecord(ctx, realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		return "", fmt.Errorf("persist subscription: %w", err)
	}
	// Register in the fan-out index (notify.go). The subscription record
	// stays authoritative for the CRUD surface; an index failure only
	// degrades notification delivery (best-effort, §4.2.2.4.2).
	if err := h.indexAdd(ctx, id); err != nil {
		h.logger.Warn("nwdaf: subscription index add failed", "subscriptionId", id, "err", err)
	}
	h.armPeriodic(ctx, id, sub)
	return id, nil
}

// CreateSubscription implements TS 29.520 §4.2.2.2 (Subscribe).
func (h *Handlers) CreateSubscription(w http.ResponseWriter, r *http.Request) {
	sub, ok := h.decodeSubscription(w, r)
	if !ok {
		return
	}

	id, err := h.storeSubscription(r.Context(), sub)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	h.logger.Info("nwdaf: analytics subscription created", "subscriptionId", id, "events", len(sub.EventSubscriptions))

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/nnwdaf-eventssubscription/v1/subscriptions/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(sub)
}

// UpdateSubscription implements TS 29.520 §4.2.2.2.3 (subscription
// update via the Subscribe service operation): a full-replacement PUT
// on the Individual NWDAF Event Subscription — e.g. a new
// notificationURI (§4.2.2.2.3 NOTE 1) or event set — answered with 200
// and the updated representation.
func (h *Handlers) UpdateSubscription(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "subscriptionId")
	if _, err := h.st.GetRecord(r.Context(), realm, storage, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown subscriptionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read subscription: "+err.Error())
		return
	}
	sub, ok := h.decodeSubscription(w, r)
	if !ok {
		return
	}
	rec, err := json.Marshal(Subscription{Sub: sub, Created: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode subscription: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist subscription: "+err.Error())
		return
	}
	// Re-arm (or drop) the periodic timer for the replacement
	// subscription: Arm on the same (entityKey, timer ID) replaces
	// atomically, and an update away from PERIODIC cancels.
	if _, periodic := periodicInterval(sub); periodic {
		h.armPeriodic(r.Context(), id, sub)
	} else {
		h.cancelPeriodic(r.Context(), id)
	}
	h.logger.Info("nwdaf: analytics subscription updated", "subscriptionId", id, "events", len(sub.EventSubscriptions))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(sub)
}

// DeleteSubscription implements TS 29.520 §4.2.2.3 (Unsubscribe).
func (h *Handlers) DeleteSubscription(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "subscriptionId")
	if _, err := h.st.GetRecord(r.Context(), realm, storage, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown subscriptionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read subscription: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete subscription: "+err.Error())
		return
	}
	if err := h.indexRemove(r.Context(), id); err != nil {
		h.logger.Warn("nwdaf: subscription index remove failed", "subscriptionId", id, "err", err)
	}
	h.cancelPeriodic(r.Context(), id)
	h.logger.Info("nwdaf: analytics subscription deleted", "subscriptionId", id)
	w.WriteHeader(http.StatusNoContent)
}

// analyticsTTL bounds how long a computed analytics result is served
// from the UDSF cache before it is recomputed.
var analyticsTTL = config.OperatorDuration("NWDAF_ANALYTICS_CACHE_TTL")

var errNoAnalytics = errors.New("no collected data for the requested analytics")

// GetAnalytics implements TS 29.520 §4.3.2.2 (GetAnalytics). Results are
// cached in UDSF (storage=analytics-cache) keyed by event id: a fresh
// cached result is served as-is (so the analytic — its timestamp and
// confidence — is consistent across replicas and survives a pod kill);
// otherwise it is recomputed and cached with a validity window.
func (h *Handlers) GetAnalytics(w http.ResponseWriter, r *http.Request) {
	event := r.URL.Query().Get("event-id")
	if event == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "event-id query parameter is mandatory")
		return
	}

	// Resolve the analytics from the catalog: (metric, subject-kind).
	// The subject is the NF type (nf-type filter) or the slice
	// (snssai filter); it folds into the cache key so distinct
	// subjects never serve each other's result.
	spec, known := analyticsCatalog[event]
	if !known {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "unsupported event-id "+event)
		return
	}
	subject := ""
	snssaiRaw := ""
	if spec.subjectKind == subjectNF {
		subject = r.URL.Query().Get("nf-type")
	} else if s := r.URL.Query().Get("snssai"); s != "" {
		snssaiRaw = s
		subject = telemetry.SliceSubject(s)
	}
	if subject == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "analytics subject is mandatory")
		return
	}
	data, samples, source, fresh, err := h.analyticsFor(r.Context(), event, subject)
	if err != nil {
		status := http.StatusInternalServerError
		cause := causeInternal
		if errors.Is(err, errNoAnalytics) {
			status = http.StatusNotFound
			cause = causeNotFound
		}
		h.writeProblem(w, status, cause, err.Error())
		return
	}
	if !fresh {
		h.logger.Info("nwdaf: analytics served (cache)", "event", event, "subject", subject)
		h.writeJSON(w, data)
		return
	}

	// Fan the fresh analytic out to the persisted event subscriptions
	// (Nnwdaf_EventsSubscription_Notify, TS 29.520 §4.2.2.4) — async and
	// best-effort, so delivery never affects this response (notify.go).
	h.notifyEvent(event, subject, snssaiRaw, data, samples)

	h.logger.Info("nwdaf: analytics served", "event", event, "subject", subject, "source", source)
	h.writeJSON(w, data)
}

// analyticsFor is the single analytics compute path — shared by
// GetAnalytics (TS 29.520 §4.3.2.2) and the periodic notification fire
// (periodic.go). A still-fresh UDSF-cached result is returned as-is
// (fresh=false, no samples); otherwise the analytic is computed over
// the DCCF-collected samples, cached, and
// persisted to the ADRF (fresh=true).
func (h *Handlers) analyticsFor(ctx context.Context, event, subject string) (data ai.AnalyticsData, samples []telemetry.LoadSample, source string, fresh bool, err error) {
	cacheKey := event
	if subject != "" {
		cacheKey = event + "@" + subject
	}

	now := time.Now().UTC()
	if cached, ok := h.cachedAnalytics(ctx, cacheKey, now); ok {
		return cached, nil, "cache", false, nil
	}

	spec := analyticsCatalog[event]
	expiry := now.Add(analyticsTTL)
	source = "dccf"
	data = ai.AnalyticsData{Start: &now, TimeStampGen: &now, Expiry: &expiry}

	if h.collector == nil {
		return ai.AnalyticsData{}, nil, "", false, fmt.Errorf("NWDAF data collector is not configured: %w", errNoAnalytics)
	}
	samples, err = h.collector.CollectedData(ctx, subject)
	if err != nil {
		return ai.AnalyticsData{}, nil, "", false, fmt.Errorf("collect analytics data for %s: %w", subject, err)
	}
	if len(samples) == 0 {
		return ai.AnalyticsData{}, nil, "", false, fmt.Errorf("%w: %s", errNoAnalytics, subject)
	}
	switch spec.metric {
	case metricLoad:
		// Load-level analytics: mean of collected load samples (NF load
		// TS 23.288 §6.5; slice load level §6.3).
		load, ok := computeLoad(samples)
		if !ok {
			return ai.AnalyticsData{}, nil, "", false, fmt.Errorf("%w: %s", errNoAnalytics, subject)
		}
		data.LoadLevel = &load
	default:
		return ai.AnalyticsData{}, nil, "", false, fmt.Errorf("unsupported analytics metric for %s", event)
	}

	if raw, err := json.Marshal(data); err == nil {
		_ = h.st.PutRecord(ctx, realm, storageAnalytics, cacheKey, state.Record{
			Body:        raw,
			ContentType: "application/json",
		})
		// Persist to the ADRF for analytics history (TS 23.288
		// §6.2.3.2). Best-effort: a storage failure must not fail the
		// analytics response the consumer asked for.
		if h.adrf != nil {
			if err := h.adrf.Store(ctx, event, "NWDAF analytics "+subject, string(raw)); err != nil {
				h.logger.Warn("nwdaf: ADRF analytics store failed", "event", event, "err", err)
			}
		}
	}
	return data, samples, source, true, nil
}

// The analytics catalog: each supported analytics id maps to a metric
// (currently load-level) and a subject kind (per-NF or per-slice).
type metricKind int

const (
	metricLoad metricKind = iota
)

const (
	subjectNF    = "nf"
	subjectSlice = "slice"
)

type analyticsSpec struct {
	metric      metricKind
	subjectKind string
}

var analyticsCatalog = map[string]analyticsSpec{
	// NF load level — TS 23.288 §6.5.
	"NF_LOAD": {metricLoad, subjectNF},
	// Slice load level — TS 23.288 §6.3.
	"SLICE_LOAD_LEVEL": {metricLoad, subjectSlice},
}

// computeLoad derives NF load analytics from the DCCF-collected
// samples for an NF type (TS 23.288 §6.5): loadLevel is the mean of the
// collected load levels (the nfLoadLevelAverage). Returns ok=false
// when the DCCF has no data.
func computeLoad(samples []telemetry.LoadSample) (load int, ok bool) {
	if len(samples) == 0 {
		return 0, false
	}
	sum := 0
	for _, s := range samples {
		sum += s.LoadLevel
	}
	load = sum / len(samples)
	return load, true
}

// cachedAnalytics returns a still-valid cached AnalyticsData for the
// event, if present.
func (h *Handlers) cachedAnalytics(ctx context.Context, event string, now time.Time) (ai.AnalyticsData, bool) {
	rec, err := h.st.GetRecord(ctx, realm, storageAnalytics, event)
	if err != nil {
		return ai.AnalyticsData{}, false
	}
	var data ai.AnalyticsData
	if err := json.Unmarshal(rec.Body, &data); err != nil {
		return ai.AnalyticsData{}, false
	}
	if data.Expiry == nil || !now.Before(time.Time(*data.Expiry)) {
		return ai.AnalyticsData{}, false // expired
	}
	return data, true
}

func (h *Handlers) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

func apiRoot(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
