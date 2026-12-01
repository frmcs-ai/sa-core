// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the LMF's Nlmf_Location handlers
// (TS 29.572 §5.2.2.2 DetermineLocation).
//
// DetermineLocation is a stateless request/response: the LMF holds no
// per-request server state, so any replica can answer. The positioning
// estimate is computed by the pure geometry engine in
// internal/positioning (NG-RAN methods of TS 38.305 §8 — E-CID,
// Multi-RTT, DL/UL-TDOA, DL-AoD, UL-AoA, A-GNSS, and their fusion),
// driven by a static gNB geometry registry plus the radio measurements
// carried in the request.
//
// # The NRPPa/LPP boundary
//
// The standard Nlmf_Location InputData does not carry raw radio
// measurements — in a full stack the LMF collects them over NRPPa to
// the NG-RAN (TS 38.455) and LPP to the UE (TS 37.355). Those wire
// codecs are outside the SBI boundary and are a later slice. To keep
// the engine exercisable end-to-end over SBI today, DetermineLocation
// accepts an optional "measurements" extension object alongside the
// standard InputData, representing the already-decoded measurements
// that layer would deliver. With no measurements and no provisioned
// gNB geometry, the handler returns the TS 29.572 §6.1.7
// ProblemDetails error path; it never fabricates a geographic estimate.
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nlmf_location"
	"github.com/makemytechnology/mmt-studio-core/nf/lmf/internal/positioning"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeInternal = "INTERNAL_ERROR"
)

// Handlers implements the Nlmf_Location endpoints.
type Handlers struct {
	logger *slog.Logger
	engine *positioning.Registry
}

// New constructs a Handlers. engine may be nil; requests that cannot
// be resolved from provisioned geometry/measurements fail closed.
func New(logger *slog.Logger, engine *positioning.Registry) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	if engine == nil {
		engine = positioning.NewRegistry(nil)
	}
	return &Handlers{logger: logger, engine: engine}
}

// Router mounts the Nlmf_Location paths; the app mounts it under
// /nlmf-loc/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/determine-location", h.DetermineLocation)
	return r
}

// DetermineLocation implements TS 29.572 §5.2.2.2 — determine and
// return the location estimate of the target UE. The optional
// InputData.measurements extension (generated from the Nlmf YAML)
// carries the NRPPa/LPP-decoded NG-RAN measurements the engine uses.
func (h *Handlers) DetermineLocation(w http.ResponseWriter, r *http.Request) {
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

	area, err := h.locate(&in, in.Measurements)
	if err != nil {
		h.logger.Error("lmf: location determination failed", "target", id, "err", err)
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}

	age := 0
	now := time.Now().UTC()
	resp := gen.LocationData{
		AgeOfLocationEstimate:       &age,
		TimestampOfLocationEstimate: &now,
		LocationEstimate:            area,
		AchievedQos:                 in.LocationQoS,
	}
	h.logger.Info("lmf: location determined",
		"clientType", string(in.ExternalClientType), "shape", string(area.Shape))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// locate computes the GeographicArea. It runs the positioning engine
// when the request carries measurements or the LMF has provisioned gNB
// geometry; otherwise it returns an error rather than inventing a GAD
// estimate that did not come from a TS 38.305 positioning method.
func (h *Handlers) locate(_ *gen.InputData, meas *gen.MeasurementInput) (gen.GeographicArea, error) {
	hasMeas := meas != nil && (plen(meas.Rtt) > 0 || plen(meas.Tdoa) > 0 ||
		plen(meas.Aoa) > 0 || plen(meas.Aod) > 0 || meas.Gnss != nil ||
		meas.TimingAdvance != nil)
	if !hasMeas && h.engine.Len() == 0 {
		return gen.GeographicArea{}, fmt.Errorf("no NRPPa/LPP measurements or provisioned gNB geometry")
	}

	fix, err := h.engine.Compute(toRequest(meas))
	if err != nil {
		return gen.GeographicArea{}, fmt.Errorf("TS 38.305 positioning computation: %w", err)
	}
	return fixToArea(fix), nil
}

// toRequest maps the generated MeasurementInput extension to a
// positioning.Request (the wire fields are pointers; deref to values).
func toRequest(m *gen.MeasurementInput) positioning.Request {
	if m == nil {
		return positioning.Request{}
	}
	req := positioning.Request{
		Method:        strOr(m.Method),
		ServingGnbID:  strOr(m.ServingGnbId),
		TimingAdvance: m.TimingAdvance,
		BeamIndex:     m.BeamIndex,
	}
	if m.Rtt != nil {
		for _, x := range *m.Rtt {
			req.RTT = append(req.RTT, positioning.RTTMeas{GnbID: x.GnbId, RTTns: f64(x.RttNs), GnbLat: f64(x.GnbLat), GnbLon: f64(x.GnbLon)})
		}
	}
	if m.Tdoa != nil {
		for _, x := range *m.Tdoa {
			req.TDOA = append(req.TDOA, positioning.TDOAMeas{GnbID: x.GnbId, RSTDns: f64(x.RstdNs), GnbLat: f64(x.GnbLat), GnbLon: f64(x.GnbLon)})
		}
	}
	if m.Aoa != nil {
		for _, x := range *m.Aoa {
			req.AoA = append(req.AoA, positioning.AoAMeas{GnbID: x.GnbId, AzimuthDeg: f64(x.AzimuthDeg), DistanceM: x.DistanceM})
		}
	}
	if m.Aod != nil {
		for _, x := range *m.Aod {
			req.AoD = append(req.AoD, positioning.AoDMeas{GnbID: x.GnbId, BeamIndex: intOr(x.BeamIndex), DistanceM: x.DistanceM})
		}
	}
	if m.Gnss != nil {
		req.GNSS = &positioning.GNSSFix{Lat: f64(m.Gnss.Lat), Lon: f64(m.Gnss.Lon), Alt: f64(m.Gnss.Alt), AccuracyM: f64(m.Gnss.AccuracyM)}
	}
	return req
}

// pointer-deref helpers for the generated (omitempty) wire fields.
func plen[T any](p *[]T) int {
	if p == nil {
		return 0
	}
	return len(*p)
}
func strOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
func f64(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}
func intOr(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// fixToArea maps a computed Fix to a GAD GeographicArea. A positive
// uncertainty yields POINT_UNCERTAINTY_CIRCLE; an altitude promotes
// the shape to POINT_ALTITUDE; otherwise a bare POINT.
func fixToArea(f positioning.Fix) gen.GeographicArea {
	area := gen.GeographicArea{
		Shape: gen.POINT,
		Point: &gen.Point{Lat: f.Lat, Lon: f.Lon},
	}
	if f.UncertaintyM > 0 {
		u := float32(f.UncertaintyM)
		c := f.Confidence
		area.Shape = gen.POINTUNCERTAINTYCIRCLE
		area.Uncertainty = &u
		area.Confidence = &c
	}
	if f.Alt != nil {
		area.Shape = gen.POINTALTITUDE
		area.Altitude = f.Alt
	}
	return area
}

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
