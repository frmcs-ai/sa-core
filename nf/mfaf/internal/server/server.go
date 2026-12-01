// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the MFAF's Nmfaf_3daDataManagement
// handlers (TS 29.576 §4.2.2.2 Configure, §4.2.2.3 Deconfigure).
//
// The notification-mapping configuration lives in UDSF (realm=mfaf) so
// any MFAF replica serves the Deconfigure for a config a killed peer
// created — the fan-out adaptor of the AI-native data fabric
// (TS 23.288).
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nmfaf_3dadatamanagement"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// UDSF realm/storage for MFAF configurations.
const (
	realm   = "mfaf"
	storage = "configurations"
)

// StateClient is the narrow platform/state surface the MFAF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// Configuration is the UDSF-persisted MFAF notification-mapping config.
type Configuration struct {
	Config  gen.MfafConfiguration `json:"config"`
	Created time.Time             `json:"created"`
}

// Handlers implements the Nmfaf_3daDataManagement endpoints.
type Handlers struct {
	st     StateClient
	notify *http.Client
	logger *slog.Logger
}

// New constructs a Handlers.
func New(st StateClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, notify: &http.Client{Timeout: config.OperatorDuration("HTTP_NOTIFY_TIMEOUT")}, logger: logger}
}

// Router mounts the Nmfaf_3daDataManagement paths; the app mounts it
// under /nmfaf-3dadatamanagement/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/configurations", h.Configure)
	r.Delete("/configurations/{transRefId}", h.Deconfigure)
	// The fan-out delivery (Nmfaf_3caDataManagement_Notify): one datum
	// → every consumer in a 3da configuration.
	r.Post("/configurations/{transRefId}/notify", h.Notify)
	return r
}

// Configure implements TS 29.576 §4.2.2.2 (Configure).
func (h *Handlers) Configure(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var cfg gen.MfafConfiguration
	if err := json.Unmarshal(body, &cfg); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "MfafConfiguration decode: "+err.Error())
		return
	}
	if len(cfg.MessageConfigurations) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "messageConfigurations is mandatory")
		return
	}

	id := uuid.NewString()
	rec, err := json.Marshal(Configuration{Config: cfg, Created: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode configuration: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist configuration: "+err.Error())
		return
	}
	h.logger.Info("mfaf: configuration created", "transRefId", id, "messageConfigs", len(cfg.MessageConfigurations))

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/nmfaf-3dadatamanagement/v1/configurations/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(cfg)
}

// Deconfigure implements TS 29.576 §4.2.2.3 (Deconfigure).
func (h *Handlers) Deconfigure(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "transRefId")
	if _, err := h.st.GetRecord(r.Context(), realm, storage, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown transRefId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read configuration: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete configuration: "+err.Error())
		return
	}
	h.logger.Info("mfaf: configuration removed", "transRefId", id)
	w.WriteHeader(http.StatusNoContent)
}

// Notify is the fan-out delivery (Nmfaf_3caDataManagement_Notify): given
// a datum (the MfafNotification request body) and a 3da configuration
// (transRefId), the MFAF delivers the datum to every consumer
// notification target in that configuration — "collected once,
// delivered to many" (TS 23.288 data fabric; the targets come from the
// §4.2.2.2 configuration). The outbound per-consumer message is an
// MfafNotification (§5.2.6.2) stamped with the consumer's correId.
// Delivery is best-effort and concurrent; the response reports how many
// of the configured consumers were reached.
func (h *Handlers) Notify(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "transRefId")
	rec, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown transRefId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read configuration: "+err.Error())
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var in gen.MfafNotification
	if err := json.Unmarshal(body, &in); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "MfafNotification decode: "+err.Error())
		return
	}
	var cfg Configuration
	if err := json.Unmarshal(rec.Body, &cfg); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode configuration: "+err.Error())
		return
	}

	var wg sync.WaitGroup
	var delivered int64
	total := 0
	for _, mc := range cfg.Config.MessageConfigurations {
		if mc.NotificationURI == nil || *mc.NotificationURI == "" {
			continue
		}
		total++
		correId := mc.CorreId
		env, _ := json.Marshal(gen.MfafNotification{CorreId: &correId, Data: in.Data})
		uri := *mc.NotificationURI
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h.deliver(r.Context(), uri, env) {
				atomic.AddInt64(&delivered, 1)
			}
		}()
	}
	wg.Wait()

	h.logger.Info("mfaf: fan-out delivered", "transRefId", id, "delivered", delivered, "total", total)
	d, t := int(delivered), total
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(gen.NotifyResult{Delivered: &d, Total: &t})
}

// deliver POSTs one envelope to a consumer URI; returns true on 2xx.
func (h *Handlers) deliver(ctx context.Context, uri string, body []byte) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.notify.Do(req)
	if err != nil {
		h.logger.Warn("mfaf: consumer delivery failed", "uri", uri, "err", err)
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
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
