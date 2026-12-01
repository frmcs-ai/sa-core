// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	nnrf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

// Cause strings per TS 29.505 §5.5 (Error handling) + TS 29.500 §5.2.7.
const (
	causeNotFound         = "USER_NOT_FOUND"
	causeBadParam         = "MANDATORY_IE_INCORRECT"
	causeUnsupportedPatch = "UNSUPPORTED_PATCH"
)

// Handlers implements the generated ServerInterface by delegating to
// a store.Storage. No state of its own.
type Handlers struct {
	store  store.Storage
	logger *slog.Logger
}

// New constructs a Handlers with the given Storage. logger defaults
// to slog.Default if nil.
func New(s store.Storage, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{store: s, logger: logger}
}

// Router mounts the generated handler tree onto a chi.Router and
// returns it. Callers typically mount under "/" since the Nudr base
// path is encoded in the per-operation URLs.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	// OAM/observability read (not a 3GPP Nudr op) — a compact list of every
	// provisioned subscriber for the core-console Subscribers view. Mounted
	// before the generated tree; chi routes both by pattern.
	r.Get("/api/udr/subscribers", h.ListSubscribers)
	r.Get("/api/udr/policies", h.ListPolicies)
	// TS 29.519 clause 5.2.4. The narrowed generated UDR surface predates
	// this resource, so mount the exact standard resource path explicitly.
	r.Get("/policy-data/ues/{ueId}/ue-policy-set", h.QueryUePolicySet)
	r.Put("/policy-data/ues/{ueId}/ue-policy-set", h.CreateOrReplaceUePolicySet)
	return gen.HandlerFromMux(h, r)
}

// ListSubscribers is an OAM/observability read: a compact summary of every
// provisioned subscriber (SUPI, auth method, slices, AMBR, DNNs, has-policy).
// It never returns key material.
func (h *Handlers) ListSubscribers(w http.ResponseWriter, r *http.Request) {
	subs, err := h.store.ListSubscribers(r.Context())
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"subscribers": subs})
}

// ListPolicies is an OAM/observability read: every SM Policy Data document
// flattened to its per slice/DNN PCC rules. Not a 3GPP Nudr operation.
func (h *Handlers) ListPolicies(w http.ResponseWriter, r *http.Request) {
	pols, err := h.store.ListPolicies(r.Context())
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"policies": pols})
}

// --- ServerInterface ---

// QueryAuthSubsData implements TS 29.505 §5.2.2.3.1 (GET on
// AuthenticationSubscription).
func (h *Handlers) QueryAuthSubsData(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	sub, err := h.store.Get(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no subscription for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	h.writeJSON(w, http.StatusOK, toGenAuthSub(sub))
}

// CreateAuthenticationSubscription implements the OAM provisioning
// write (PUT on AuthenticationSubscription). 3GPP TS 29.505 §5.2.2.2
// defines only GET/PATCH on this resource — creating the long-term key
// material is deliberately OAM-scope, and this PUT is that surface
// (the OSS provisioning-gateway's south side lands credentials here).
// Body is the standard TS 29.505 §5.4.2.2 data model; enc* fields
// are stored verbatim (encryption is the provisioner's concern).
func (h *Handlers) CreateAuthenticationSubscription(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var in gen.AuthenticationSubscription
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode AuthenticationSubscription: "+err.Error())
		return
	}
	if in.AuthenticationMethod == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "authenticationMethod is required")
		return
	}
	if err := h.store.Put(r.Context(), fromGenAuthSub(ueId, in)); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ModifyAuthentication implements TS 29.505 §5.2.2.3.2 (PATCH on
// AuthenticationSubscription).
// Accepts ONLY "replace" ops on a small whitelist of SQN-related
// paths. Anything else: 400 UNSUPPORTED_PATCH.
func (h *Handlers) ModifyAuthentication(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var patches gen.ModifyAuthenticationApplicationJSONPatchPlusJSONBody
	if err := json.NewDecoder(r.Body).Decode(&patches); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode JSON-Patch: "+err.Error())
		return
	}
	if len(patches) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "empty patch list")
		return
	}

	// Load current row first; the patch is a delta on the persisted
	// SequenceNumber, so we need a baseline.
	current, err := h.store.Get(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no subscription for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}

	sn := current.SequenceNumber
	if err := applyPatchesToSQN(patches, &sn); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeUnsupportedPatch, err.Error())
		return
	}

	if err := h.store.UpdateSequenceNumber(r.Context(), ueId, sn); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no subscription for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// applyPatchesToSQN applies a narrow whitelist of JSON-Patch ops to a
// SequenceNumber. Supported (TS 29.505 §5.2.2.3.2):
//
//	{ "op": "replace", "path": "/sequenceNumber/sqn",         "value": "<48-bit-hex>" }
//	{ "op": "replace", "path": "/sequenceNumber/sqnScheme",   "value": "GENERAL|NON_TIME_BASED|TIME_BASED" }
//	{ "op": "replace", "path": "/sequenceNumber/indLength",   "value": <int 0..32> }
//	{ "op": "replace", "path": "/sequenceNumber/lastIndexes", "value": { "...": <int> } }
//
// Anything else returns an error and is surfaced as 400
// UNSUPPORTED_PATCH.
func applyPatchesToSQN(patches []nnrf.PatchItem, sn *store.SequenceNumber) error {
	for i, p := range patches {
		if p.Op != "replace" {
			return fmt.Errorf("patch[%d]: only op=replace is allowed in Phase 1 (got %q)", i, p.Op)
		}
		switch p.Path {
		case "/sequenceNumber/sqn":
			v, ok := p.Value.(string)
			if !ok {
				return fmt.Errorf("patch[%d]: sqn must be a string", i)
			}
			sn.Sqn = v
		case "/sequenceNumber/sqnScheme":
			v, ok := p.Value.(string)
			if !ok {
				return fmt.Errorf("patch[%d]: sqnScheme must be a string", i)
			}
			switch v {
			case "GENERAL", "NON_TIME_BASED", "TIME_BASED":
				sn.SqnScheme = v
			default:
				return fmt.Errorf("patch[%d]: sqnScheme must be GENERAL|NON_TIME_BASED|TIME_BASED (got %q)", i, v)
			}
		case "/sequenceNumber/indLength":
			// JSON numbers decode as float64.
			f, ok := p.Value.(float64)
			if !ok {
				return fmt.Errorf("patch[%d]: indLength must be a number", i)
			}
			n := int(f)
			if n < 0 || n > 32 {
				return fmt.Errorf("patch[%d]: indLength=%d out of range 0..32", i, n)
			}
			sn.IndLength = n
		case "/sequenceNumber/lastIndexes":
			m, ok := p.Value.(map[string]any)
			if !ok {
				return fmt.Errorf("patch[%d]: lastIndexes must be an object", i)
			}
			out := make(map[string]int, len(m))
			for k, v := range m {
				f, ok := v.(float64)
				if !ok {
					return fmt.Errorf("patch[%d]: lastIndexes[%q] must be a number", i, k)
				}
				out[k] = int(f)
			}
			sn.LastIndexes = out
		default:
			return fmt.Errorf("patch[%d]: unsupported path %q (Phase 1 allows /sequenceNumber/* only)", i, p.Path)
		}
	}
	return nil
}

// --- type translation ---

// fromGenAuthSub is the inverse of toGenAuthSub: wire → store types
// for the provisioning PUT.
func fromGenAuthSub(supi string, in gen.AuthenticationSubscription) store.AuthSubscription {
	out := store.AuthSubscription{
		Supi:                 supi,
		AuthenticationMethod: store.AuthMethod(in.AuthenticationMethod),
	}
	if in.EncPermanentKey != nil {
		out.EncPermanentKey = *in.EncPermanentKey
	}
	if in.ProtectionParameterId != nil {
		out.ProtectionParameterId = *in.ProtectionParameterId
	}
	if in.AuthenticationManagementField != nil {
		out.AuthenticationManagementField = *in.AuthenticationManagementField
	}
	if in.AlgorithmId != nil {
		out.AlgorithmId = *in.AlgorithmId
	}
	if in.EncOpcKey != nil {
		out.EncOpcKey = *in.EncOpcKey
	}
	if in.EncTopcKey != nil {
		out.EncTopcKey = *in.EncTopcKey
	}
	if in.VectorGenerationInHss != nil {
		out.VectorGenerationInHss = *in.VectorGenerationInHss
	}
	if in.SequenceNumber != nil {
		sn := store.SequenceNumber{}
		if in.SequenceNumber.SqnScheme != nil {
			sn.SqnScheme = string(*in.SequenceNumber.SqnScheme)
		}
		if in.SequenceNumber.Sqn != nil {
			sn.Sqn = *in.SequenceNumber.Sqn
		}
		if in.SequenceNumber.IndLength != nil {
			sn.IndLength = *in.SequenceNumber.IndLength
		}
		if in.SequenceNumber.LastIndexes != nil {
			sn.LastIndexes = *in.SequenceNumber.LastIndexes
		}
		out.SequenceNumber = sn
	}
	return out
}

func toGenAuthSub(s store.AuthSubscription) gen.AuthenticationSubscription {
	out := gen.AuthenticationSubscription{
		AuthenticationMethod: gen.AuthMethod(s.AuthenticationMethod),
	}
	if s.EncPermanentKey != "" {
		v := s.EncPermanentKey
		out.EncPermanentKey = &v
	}
	if s.ProtectionParameterId != "" {
		v := s.ProtectionParameterId
		out.ProtectionParameterId = &v
	}
	if s.AuthenticationManagementField != "" {
		v := s.AuthenticationManagementField
		out.AuthenticationManagementField = &v
	}
	if s.AlgorithmId != "" {
		v := s.AlgorithmId
		out.AlgorithmId = &v
	}
	if s.EncOpcKey != "" {
		v := s.EncOpcKey
		out.EncOpcKey = &v
	}
	if s.EncTopcKey != "" {
		v := s.EncTopcKey
		out.EncTopcKey = &v
	}
	if s.VectorGenerationInHss {
		v := true
		out.VectorGenerationInHss = &v
	}
	if hasSequenceNumberPayload(s.SequenceNumber) {
		sn := toGenSequenceNumber(s.SequenceNumber)
		out.SequenceNumber = &sn
	}
	return out
}

func hasSequenceNumberPayload(sn store.SequenceNumber) bool {
	return sn.SqnScheme != "" || sn.Sqn != "" || sn.IndLength != 0 || len(sn.LastIndexes) > 0
}

func toGenSequenceNumber(sn store.SequenceNumber) gen.SequenceNumber {
	out := gen.SequenceNumber{}
	if sn.SqnScheme != "" {
		v := gen.SequenceNumberSqnScheme(sn.SqnScheme)
		out.SqnScheme = &v
	}
	if sn.Sqn != "" {
		v := sn.Sqn
		out.Sqn = &v
	}
	if sn.IndLength != 0 {
		v := sn.IndLength
		out.IndLength = &v
	}
	if len(sn.LastIndexes) > 0 {
		// Generated map type is *map[string]int.
		cp := make(map[string]int, len(sn.LastIndexes))
		for k, v := range sn.LastIndexes {
			cp[k] = v
		}
		out.LastIndexes = &cp
	}
	return out
}

// --- response helpers ---

func (h *Handlers) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Error("udr: encode response", "err", err)
	}
}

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
		h.logger.Error("udr: encode ProblemDetails", "err", err)
	}
}
