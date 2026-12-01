// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the GMLC's Ngmlc_Location handlers:
// ProvideLocation (TS 29.515 §5.2.2.2, a stateless query) and the
// deferred-location update subscription lifecycle
// (LocationUpdateSubscribe §5.2.2.7 / LocationUpdateUnsubscribe
// §5.2.2.8).
//
// ProvideLocation holds no per-request server state. When an AMF
// client is wired the GMLC takes the spec-shaped 5GC-MT-LR hop —
// Namf_Location ProvidePositioningInfo (TS 29.518 §5.5.2.2) toward
// the serving AMF, which validates the UE context and triggers the
// LMF (an unknown UE surfaces as this GMLC's 404). Without an AMF but
// with an LMF client, the GMLC routes the query directly to
// Nlmf_Location DetermineLocation (TS 29.572 §5.2.2.2) and relays the
// LMF's estimate. No estimate is invented when a producer is absent or
// fails; TS 29.515 §6.1.6.3 defines the ProblemDetails error response.
// Deferred-location subscriptions live in UDSF (realm=gmlc) so any
// replica serves the Unsubscribe.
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
	namfgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_location"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/ngmlc_location"
	nlmfgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nlmf_location"
	"github.com/makemytechnology/mmt-studio-core/nf/gmlc/internal/namf"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// UDSF realm/storage for deferred-location subscriptions.
const (
	realm   = "gmlc"
	storage = "loc-update-subs"
)

// StateClient is the narrow platform/state surface the GMLC needs for
// deferred-location subscriptions. May be nil (subscriptions disabled).
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// Subscription is the UDSF-persisted deferred-location subscription.
type Subscription struct {
	Subs    gen.LocUpdateSubs `json:"subs"`
	Created time.Time         `json:"created"`
}

// LmfClient is the slim Nlmf_Location surface the GMLC consumes
// (implemented by nf/gmlc/internal/nlmf.Client). Defined locally so
// tests can fake it without an HTTP server.
type LmfClient interface {
	DetermineLocation(ctx context.Context, in nlmfgen.InputData) (*nlmfgen.LocationData, error)
}

// AmfClient is the slim Namf_Location surface the GMLC consumes
// (implemented by nf/gmlc/internal/namf.Client). An unknown-UE 404
// surfaces as namf.ErrUENotFound.
type AmfClient interface {
	ProvidePositioningInfo(ctx context.Context, ueContextID string, in namfgen.RequestPosInfo) (*namfgen.ProvidePosInfoExt, error)
}

// Handlers implements the Ngmlc_Location endpoints.
type Handlers struct {
	st     StateClient // nil ⇒ deferred-location subscriptions disabled
	amf    AmfClient   // nil ⇒ no AMF hop (direct LMF only)
	lmf    LmfClient   // nil ⇒ no direct positioning producer
	logger *slog.Logger
}

// New constructs a Handlers. st may be nil (ProvideLocation only);
// amf may be nil (no Namf_Location hop); lmf may be nil only when the
// AMF path is configured.
func New(st StateClient, amf AmfClient, lmf LmfClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, amf: amf, lmf: lmf, logger: logger}
}

// Router mounts the Ngmlc_Location paths; the app mounts it under
// /ngmlc-loc/v1. Subscription routes are mounted only when a state
// client is present.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/provide-location", h.ProvideLocation)
	if h.st != nil {
		r.Post("/loc-update-subs", h.LocationUpdateSubscribe)
		r.Delete("/loc-update-subs/{subscriptionId}", h.LocationUpdateUnsubscribe)
	}
	return r
}

// ProvideLocation implements TS 29.515 §5.2.2.2 — return the current
// location estimate of the target UE.
func (h *Handlers) ProvideLocation(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var in gen.InputData
	if err := json.Unmarshal(body, &in); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "InputData decode: "+err.Error())
		return
	}
	if in.ExternalClientType == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "externalClientType is mandatory")
		return
	}
	id := ""
	if in.Supi != nil {
		id = string(*in.Supi)
	} else if in.Gpsi != nil {
		id = string(*in.Gpsi)
	}
	if id == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "one of supi/gpsi is required")
		return
	}

	var resp gen.LocationDataExt
	var source string
	if h.amf != nil {
		resp, source, err = h.locateViaAMF(r.Context(), id, &in)
	}
	if err != nil {
		if errors.Is(err, namf.ErrUENotFound) {
			// The serving AMF does not know this UE — surface the
			// GMLC's not-found shape (TS 29.515 §6.1.6.3).
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown target UE "+id)
			return
		}
		h.logger.Error("gmlc: AMF ProvidePositioningInfo failed", "err", err)
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"Namf_Location ProvidePositioningInfo failed: "+err.Error())
		return
	}
	if source == "" {
		resp, source, err = h.locate(r.Context(), &in)
		if err != nil {
			h.logger.Error("gmlc: LMF DetermineLocation failed", "err", err)
			h.writeProblem(w, http.StatusInternalServerError, causeInternal,
				"Nlmf_Location DetermineLocation failed: "+err.Error())
			return
		}
	}
	h.logger.Info("gmlc: location provided",
		"clientType", string(in.ExternalClientType), "hasSupi", in.Supi != nil, "source", source)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// locateViaAMF takes the spec-shaped hop when an AMF client is wired:
// Namf_Location ProvidePositioningInfo (TS 29.518 §5.5.2.2) toward
// the serving AMF, which validates the UE context and triggers the
// LMF. Returns source=="" when no AMF is wired or the hop failed
// (err then says why; namf.ErrUENotFound is terminal — the AMF is
// authoritative for "no such UE").
func (h *Handlers) locateViaAMF(ctx context.Context, id string, in *gen.InputData) (gen.LocationDataExt, string, error) {
	if h.amf == nil {
		return gen.LocationDataExt{}, "", nil
	}
	req := namfgen.RequestPosInfo{
		LcsClientType: namfgen.ExternalClientType(in.ExternalClientType),
		LcsLocation:   namfgen.CURRENTLOCATION,
		Supi:          in.Supi,
		Gpsi:          in.Gpsi,
	}
	if in.LocationQoS != nil {
		var qos namfgen.LocationQoS
		if convertJSON(in.LocationQoS, &qos) == nil {
			req.LcsQoS = &qos
		}
	}
	if in.SupportedGADShapes != nil && len(*in.SupportedGADShapes) > 0 {
		shapes := *in.SupportedGADShapes
		first := namfgen.SupportedGADShapes(shapes[0])
		req.LcsSupportedGADShapes = &first
		if rest := shapes[1:]; len(rest) > 0 {
			add := make([]namfgen.SupportedGADShapes, 0, len(rest))
			for _, s := range rest {
				add = append(add, namfgen.SupportedGADShapes(s))
			}
			req.AdditionalSuppGADShapes = &add
		}
	}
	out, err := h.amf.ProvidePositioningInfo(ctx, id, req)
	if err != nil {
		return gen.LocationDataExt{}, "", err
	}
	var resp gen.LocationDataExt
	if err := convertJSON(out, &resp); err != nil {
		return gen.LocationDataExt{}, "", err
	}
	resp.Supi = in.Supi
	resp.Gpsi = in.Gpsi
	return resp, "amf", nil
}

// LocationUpdateSubscribe implements TS 29.515 §5.2.2.7 — create a
// deferred-location update subscription.
func (h *Handlers) LocationUpdateSubscribe(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var subs gen.LocUpdateSubs
	if err := json.Unmarshal(body, &subs); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "LocUpdateSubs decode: "+err.Error())
		return
	}
	if subs.NotifUri == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "notifUri is mandatory")
		return
	}

	id := uuid.NewString()
	rec, err := json.Marshal(Subscription{Subs: subs, Created: time.Now().UTC()})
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
	h.logger.Info("gmlc: deferred-location subscription created", "subscriptionId", id)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", fmt.Sprintf("%s/ngmlc-loc/v1/loc-update-subs/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(subs)
}

// LocationUpdateUnsubscribe implements TS 29.515 §5.2.2.8 — cancel a
// deferred-location update subscription.
func (h *Handlers) LocationUpdateUnsubscribe(w http.ResponseWriter, r *http.Request) {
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
	h.logger.Info("gmlc: deferred-location subscription cancelled", "subscriptionId", id)
	w.WriteHeader(http.StatusNoContent)
}

// locate resolves the target via Nlmf_Location. TS 29.515 does not
// permit a GMLC to synthesize LocationDataExt when the producer is
// absent or returns an error.
func (h *Handlers) locate(ctx context.Context, in *gen.InputData) (gen.LocationDataExt, string, error) {
	if h.lmf == nil {
		return gen.LocationDataExt{}, "", errors.New("no LMF producer configured")
	}
	// The generated packages project the same TS 29.572 GAD shapes
	// under distinct Go types; JSON conversion preserves the codec model.
	var lmfIn nlmfgen.InputData
	if err := convertJSON(in, &lmfIn); err != nil {
		return gen.LocationDataExt{}, "", fmt.Errorf("map InputData: %w", err)
	}
	out, err := h.lmf.DetermineLocation(ctx, lmfIn)
	if err != nil {
		return gen.LocationDataExt{}, "", err
	}
	var resp gen.LocationDataExt
	if err := convertJSON(out, &resp); err != nil {
		return gen.LocationDataExt{}, "", fmt.Errorf("map LocationData: %w", err)
	}
	resp.Supi = in.Supi
	resp.Gpsi = in.Gpsi
	return resp, "lmf", nil
}

// convertJSON round-trips src into dst — used to map shape-identical
// structs across generated SBI packages.
func convertJSON(src, dst any) error {
	raw, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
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
