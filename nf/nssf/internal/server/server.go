// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the NSSF's NSSelection HTTP handlers.
package server

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	nrfm "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnssf_nsselection"
	"github.com/makemytechnology/mmt-studio-core/nf/nssf/internal/policy"
)

// Cause strings — TS 29.531 §6.1.7.3.
const (
	causeNoSlice    = "NO_NETWORK_SLICE_AVAILABLE"
	causeBadParam   = "MANDATORY_IE_INCORRECT"
	causeInternal   = "INTERNAL_ERROR"
)

// Handlers implements the generated NSSelection ServerInterface
// against a *policy.Policy. The handler is fully stateless — no
// per-UE memory, no peer NF calls; everything is a pure function
// of the request parameters and the loaded policy.
type Handlers struct {
	policy *policy.Policy
	logger *slog.Logger
}

// New constructs a Handlers.
func New(p *policy.Policy, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{policy: p, logger: logger}
}

// Router mounts a hand-rolled chi.Router. The generated
// HandlerFromMux is intentionally NOT used here — oapi-codegen's
// runtime cannot encode/decode nested-array objects ("Snssai
// inside SliceInfoForRegistration.RequestedNssai") in form-style
// query parameters, which is what its default-explode-form decoder
// expects. TS 29.531 leaves the wire encoding loose; the operator
// convention (free5gc, open5gs) is to URL-escape a JSON literal
// for `slice-info-request-for-registration` and `tai`. This handler
// implements that convention.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Get("/network-slice-information", h.handleNSSelection)
	return r
}

// handleNSSelection is the hand-rolled query decoder. JSON-encoded
// `tai` and `slice-info-request-for-registration` query parameters.
func (h *Handlers) handleNSSelection(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	nfType := q.Get("nf-type")
	if nfType == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "nf-type is mandatory")
		return
	}
	taiRaw := q.Get("tai")
	if taiRaw == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "tai is mandatory")
		return
	}
	var tai gen.Tai
	if err := json.Unmarshal([]byte(taiRaw), &tai); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "tai JSON decode: "+err.Error())
		return
	}
	sliceRaw := q.Get("slice-info-request-for-registration")
	if sliceRaw == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "slice-info-request-for-registration is mandatory")
		return
	}
	var sliceInfo gen.SliceInfoForRegistration
	if err := json.Unmarshal([]byte(sliceRaw), &sliceInfo); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "slice-info JSON decode: "+err.Error())
		return
	}
	params := gen.NSSelectionGetParams{
		NfType:                          nrfm.NFType(nfType),
		SliceInfoRequestForRegistration: sliceInfo,
		Tai:                             tai,
	}
	h.NSSelectionGet(w, r, params)
}

// NSSelectionGet implements TS 29.531 §5.2.2.2.2 (NSSelection during
// AMF registration).
func (h *Handlers) NSSelectionGet(w http.ResponseWriter, r *http.Request, params gen.NSSelectionGetParams) {
	if params.NfType == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "nf-type is mandatory")
		return
	}
	if params.Tai.Tac == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "tai.tac is mandatory")
		return
	}

	// Render the PLMN as decimal MCC+MNC (matches our policy YAML).
	plmn := plmnDecimal(params.Tai.PlmnId)

	requested := toPolicySnssais(deref(params.SliceInfoRequestForRegistration.RequestedNssai))
	subscribed := subscribedSnssais(params.SliceInfoRequestForRegistration.SubscribedNssai)

	decision, err := h.policy.Decide(plmn, params.Tai.Tac, requested, subscribed)
	if err != nil {
		if errors.Is(err, policy.ErrForbidden) {
			h.writeProblem(w, http.StatusForbidden, causeNoSlice,
				"no network slice available for plmn="+plmn+" tac="+params.Tai.Tac)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}

	// Build the response.
	allowedGen := make([]gen.AllowedSnssai, 0, len(decision.Allowed))
	for _, s := range decision.Allowed {
		allowedGen = append(allowedGen, gen.AllowedSnssai{
			AllowedSnssai: toGenSnssai(s),
		})
	}
	allowedNssai := []gen.AllowedNssai{{
		AccessType:        "3GPP_ACCESS",
		AllowedSnssaiList: allowedGen,
	}}
	out := gen.AuthorizedNetworkSliceInfo{
		AllowedNssaiList: &allowedNssai,
	}
	if decision.TargetAmfSet != "" {
		t := decision.TargetAmfSet
		out.TargetAmfSet = &t
	}
	if len(decision.Rejected) > 0 {
		rejected := common.SnssaiList{}
		for _, s := range decision.Rejected {
			rejected = append(rejected, toGenSnssai(s))
		}
		out.RejectedNssaiInPlmn = &rejected
	}

	h.logger.Info("nssf: NSSelectionGet",
		"nfType", params.NfType,
		"plmn", plmn,
		"tac", params.Tai.Tac,
		"allowed", len(decision.Allowed),
		"targetAmfSet", decision.TargetAmfSet)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(out); err != nil {
		h.logger.Error("nssf: encode response", "err", err)
	}
}

// --- conversion helpers ---

func toPolicySnssais(in common.SnssaiList) []policy.Snssai {
	out := make([]policy.Snssai, 0, len(in))
	for _, s := range in {
		out = append(out, policy.Snssai{SST: s.Sst, SD: derefString(s.Sd)})
	}
	return out
}

func subscribedSnssais(in *[]gen.SubscribedSnssai) []policy.Snssai {
	if in == nil {
		return nil
	}
	out := make([]policy.Snssai, 0, len(*in))
	for _, s := range *in {
		out = append(out, policy.Snssai{SST: s.SubscribedSnssai.Sst, SD: derefString(s.SubscribedSnssai.Sd)})
	}
	return out
}

func toGenSnssai(s policy.Snssai) common.Snssai {
	out := common.Snssai{Sst: s.SST}
	if s.SD != "" {
		sd := s.SD
		out.Sd = &sd
	}
	return out
}

func deref(p *common.SnssaiList) common.SnssaiList {
	if p == nil {
		return nil
	}
	return *p
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// plmnDecimal renders a TS 29.571 PlmnId as "{mcc}{mnc}" decimal,
// matching the format the policy YAML uses for PLMN matching.
func plmnDecimal(p common.PlmnId) string {
	return p.Mcc + p.Mnc
}

// --- response helpers ---

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status}
	if cause != "" {
		c := cause
		pd.Cause = &c
	}
	if detail != "" {
		d := detail
		pd.Detail = &d
	}
	if err := json.NewEncoder(w).Encode(pd); err != nil {
		h.logger.Error("nssf: encode ProblemDetails", "err", err)
	}
}
