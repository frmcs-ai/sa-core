// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package namfloc implements the AMF's Namf_Location SBI surface —
// the ProvidePositioningInfo receiver (TS 29.518 §5.5.2.2) a GMLC
// calls to obtain a UE's location through the serving AMF. The AMF
// validates that it serves the UE (SUPI index → UECtx in UDSF),
// triggers Nlmf_Location DetermineLocation toward the LMF
// (TS 29.572 §5.2.2.2), and relays the estimate.
//
// The operation is a stateless request/response: the AMF persists
// nothing for it, so any replica can answer. What the AMF adds over a
// direct GMLC→LMF call is the UE-context check (unknown UE ⇒ 404)
// plus the access enrichment the UECtx actually holds: this AMF's NF
// instance id (TS 29.572 §6.1.6.2.2 InputData amfId), the serving
// gNB's Global RAN Node ID (captured at NG Setup / InitialUEMessage)
// in the Nlmf measurements.servingGnbId extension slot the LMF's
// E-CID anchor consumes, and — when the RAN reported NGAP
// UserLocationInformation (TS 38.413 §9.3.1.16, persisted on the
// UECtx) — the serving NR cell as the spec's InputData ncgi
// (TS 29.572 §6.1.6.2.2: "the identifier of the NR cell serving the
// UE"). A UE whose RAN never sent ULI keeps the gNB-granularity-only
// request shape.
package namfloc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_location"
	nlmfgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nlmf_location"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// LmfClient is the slim Nlmf_Location surface the AMF consumes
// (implemented by nf/amf/internal/nlmf.Client). Defined locally so
// tests can fake it without an HTTP server.
type LmfClient interface {
	DetermineLocation(ctx context.Context, in nlmfgen.InputData) (*nlmfgen.LocationData, error)
}

// Handlers implements the Namf_Location receiver.
type Handlers struct {
	st     gmm.RecordGetter
	lmf    LmfClient
	amfID  uuid.UUID
	logger *slog.Logger
}

// New builds the handler. st resolves the SUPI index + UECtx (a
// *state.Client in production); amfID is this AMF's NF instance id,
// forwarded as the Nlmf InputData amfId.
func New(st gmm.RecordGetter, lmf LmfClient, amfID uuid.UUID, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, lmf: lmf, amfID: amfID, logger: logger}
}

// Router mounts the Namf_Location paths; the app mounts it under
// /namf-loc/v1 (TS 29.518 §6.4.1).
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/{ueContextId}/provide-pos-info", h.ProvidePositioningInfo)
	return r
}

// ProvidePositioningInfo implements TS 29.518 §5.5.2.2 via the
// "provide-pos-info" custom operation (§6.4.3.2.4.2): resolve the UE
// by SUPI (the ueContextId — §6.4.3.2.4.2.1 also allows PEI/GPSI,
// which this AMF does not index), consume the LMF's DetermineLocation
// enriched with the UE's serving-gNB identity, and return the
// estimate as ProvidePosInfoExt.
func (h *Handlers) ProvidePositioningInfo(w http.ResponseWriter, r *http.Request) {
	supi := chi.URLParam(r, "ueContextId")

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var req gen.RequestPosInfo
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "RequestPosInfo decode: "+err.Error())
		return
	}
	// Mandatory IEs (TS 29.518 §6.4.6.2.2: lcsClientType, lcsLocation).
	if req.LcsClientType == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "lcsClientType is mandatory")
		return
	}
	if req.LcsLocation == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "lcsLocation is mandatory")
		return
	}

	ctx := r.Context()
	idx, err := gmm.ReadSUPIIndex(ctx, h.st, supi)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown UE "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "resolve UE: "+err.Error())
		return
	}
	u, err := gmm.LoadUECtx(ctx, h.st, idx.AMFUENGAPID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown UE "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "load UE context: "+err.Error())
		return
	}

	out, err := h.lmf.DetermineLocation(ctx, h.buildLMFInput(supi, u, &req))
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "LMF DetermineLocation: "+err.Error())
		return
	}

	var resp gen.ProvidePosInfoExt
	if err := convertJSON(out.LocationEstimate, &resp.LocationEstimate); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "map location estimate: "+err.Error())
		return
	}
	resp.AgeOfLocationEstimate = out.AgeOfLocationEstimate
	resp.TimestampOfLocationEstimate = out.TimestampOfLocationEstimate

	h.logger.Info("namfloc: positioning info provided",
		"supi", supi, "clientType", string(req.LcsClientType),
		"servingGnb", u.GNBGlobalIDHex)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// buildLMFInput maps the RequestPosInfo to the Nlmf InputData
// (TS 29.572 §6.1.6.2.2), adding what the AMF knows about the UE:
// the amfId (so the LMF can route LCS N1/N2 back through this AMF),
// the serving gNB's Global RAN Node ID from the UECtx, carried in
// the measurements.servingGnbId extension — the E-CID anchor hint —
// and the serving NR cell as the spec's ncgi attribute when NGAP
// UserLocationInformation was persisted (TS 38.413 §9.3.1.16). A UE
// whose RAN never reported ULI carries no ncgi — the field is never
// fabricated from the gNB identity.
func (h *Handlers) buildLMFInput(supi string, u *gmm.UECtx, req *gen.RequestPosInfo) nlmfgen.InputData {
	s := common.Supi(supi)
	in := nlmfgen.InputData{
		ExternalClientType: nlmfgen.ExternalClientType(req.LcsClientType),
		Supi:               &s,
		Gpsi:               req.Gpsi,
	}
	if h.amfID != uuid.Nil {
		id := common.NfInstanceId(h.amfID)
		in.AmfId = &id
	}
	if req.LcsQoS != nil {
		var qos nlmfgen.LocationQoS
		if convertJSON(req.LcsQoS, &qos) == nil {
			in.LocationQoS = &qos
		}
	}
	var shapes []nlmfgen.SupportedGADShapes
	if req.LcsSupportedGADShapes != nil {
		shapes = append(shapes, nlmfgen.SupportedGADShapes(*req.LcsSupportedGADShapes))
	}
	if req.AdditionalSuppGADShapes != nil {
		for _, sh := range *req.AdditionalSuppGADShapes {
			shapes = append(shapes, nlmfgen.SupportedGADShapes(sh))
		}
	}
	if len(shapes) > 0 {
		in.SupportedGADShapes = &shapes
	}
	if u.GNBGlobalIDHex != "" {
		gnb := u.GNBGlobalIDHex
		in.Measurements = &nlmfgen.MeasurementInput{ServingGnbId: &gnb}
	}
	// Serving NR cell (TS 29.572 §6.1.6.2.2 InputData ncgi) from the
	// persisted NGAP User Location Information (TS 38.413 §9.3.1.16).
	// The NR-CGI's own PLMN is authoritative for the ncgi.plmnId.
	if u.NRCellIDHex != "" && len(u.NRCGIPLMN) == 3 {
		mcc, mnc := plmnFromBCD(u.NRCGIPLMN)
		in.Ncgi = &nlmfgen.Ncgi{
			NrCellId: u.NRCellIDHex,
			PlmnId:   common.PlmnId{Mcc: mcc, Mnc: mnc},
		}
	}
	return in
}

// plmnFromBCD decodes a 3-octet BCD-coded PLMN identity (TS 24.008
// §10.5.1.3) into (mcc, mnc) decimal strings — same packing as the
// gmm decoder; duplicated locally to keep the SBI handler free of a
// gmm internals export.
func plmnFromBCD(b []byte) (mcc, mnc string) {
	mccD := []byte{b[0] & 0x0f, b[0] >> 4, b[1] & 0x0f}
	mnc3 := b[1] >> 4
	mncD := []byte{b[2] & 0x0f, b[2] >> 4, mnc3}
	mcc = string([]byte{'0' + mccD[0], '0' + mccD[1], '0' + mccD[2]})
	if mncD[2] == 0xf {
		mnc = string([]byte{'0' + mncD[0], '0' + mncD[1]})
	} else {
		mnc = string([]byte{'0' + mncD[0], '0' + mncD[1], '0' + mncD[2]})
	}
	return mcc, mnc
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

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
