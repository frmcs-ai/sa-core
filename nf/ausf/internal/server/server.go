// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the Nausf_UEAuthentication ServerInterface.
//
// Two operations, per TS 29.509 §5.1 + TS 33.501 §6.1.3.2.0:
//
//	POST /ue-authentications              — start 5G-AKA, mint AV via UDM
//	PUT  /ue-authentications/{id}/5g-aka-confirmation
//	                                       — verify RES*, return K_SEAF
//
// In Phase 1, the authCtxId is the SUPI itself (one outstanding auth
// per subscriber at a time). AuthCtx state is held in UDSF with TTL
// = 30 s; the structural expiry is the timeout — no FSM ceremony.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nausf_ueauthentication"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/auth"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings per TS 29.509 §6.1.7 + TS 29.500 §5.2.7.
const (
	causeUserNotFound   = "USER_NOT_FOUND"
	causeBadParam       = "MANDATORY_IE_INCORRECT"
	causeNotImplemented = "NOT_IMPLEMENTED"
	causeInternal       = "SYSTEM_FAILURE"
	causeContextExpired = "AUTH_CONTEXT_NOT_FOUND"
)

// Auth context constants for UDSF placement.
const (
	udsfRealm   = "ausf"
	udsfStorage = "auth-ctx"
	authCtxTTL  = 30 * time.Second // TS 33.501 §6.1.3.2.0 — implicit timeout
)

// UDMClient is the narrow contract the handlers depend on; satisfied
// in production by *client.UDM and in tests by an inline mock.
type UDMClient interface {
	GenerateAuthData(ctx context.Context, supiOrSuci, snName string, resync *client.ResyncInfo) (client.AV, error)
	ConfirmAuth(ctx context.Context, supi, snName string, ausfInstanceId uuid.UUID, success bool) error
}

// StateClient is the narrow contract for AuthCtx persistence; in
// production this is *state.Client.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// Handlers implements gen.ServerInterface.
type Handlers struct {
	udm    UDMClient
	state  StateClient
	id     uuid.UUID
	logger *slog.Logger
}

// New constructs Handlers. ausfInstanceId is the AUSF's NF UUID,
// generated at startup and stable for the process lifetime.
func New(udm UDMClient, st StateClient, ausfInstanceId uuid.UUID, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{udm: udm, state: st, id: ausfInstanceId, logger: logger}
}

// Router mounts the generated handler tree on chi.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	return gen.HandlerFromMux(h, r)
}

// authCtxRecord is the JSON payload persisted in UDSF between the
// POST (challenge issued) and the PUT (RES* arriving). 30-second TTL.
type authCtxRecord struct {
	Supi     string `json:"supi"`
	XresStar []byte `json:"xresStar"`
	KAUSF    []byte `json:"kausf"`
	KSEAF    []byte `json:"kseaf"`
	SnName   string `json:"snName"`
	// EAP-AKA' fields (set when the run is EAP_AKA_PRIME).
	EAP  bool   `json:"eap,omitempty"`
	XRES []byte `json:"xres,omitempty"` // AKA RES the AT_RES must match
	KAut []byte `json:"kAut,omitempty"` // K_aut for AT_MAC verification
}

// --- ServerInterface ---

// PostUeAuthentications implements TS 29.509 §5.2.2.2.2 (5G AKA
// — POST /ue-authentications, the "Authenticate" service operation).
func (h *Handlers) PostUeAuthentications(w http.ResponseWriter, r *http.Request) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var req gen.AuthenticationInfo
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode AuthenticationInfo: "+err.Error())
		return
	}
	if req.ServingNetworkName == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "servingNetworkName is required")
		return
	}
	if req.SupiOrSuci == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "supiOrSuci is required")
		return
	}
	// SUPI (imsi-) and SUCI (suci-) are both accepted: the AUSF is
	// identity-agnostic and forwards supiOrSuci to the UDM, whose SIDF
	// de-conceals a SUCI (TS 33.501 §6.12.2). Anything else is a bad
	// request.
	if !strings.HasPrefix(req.SupiOrSuci, "imsi-") && !strings.HasPrefix(req.SupiOrSuci, "suci-") {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "supiOrSuci must be a SUPI (imsi-...) or SUCI (suci-...)")
		return
	}

	// On a sync failure the AMF re-sends with the UE's AUTS; forward it
	// to the UDM, which recovers SQN_MS and re-mints (TS 33.102 §6.3.5).
	var resync *client.ResyncInfo
	if ri := req.ResynchronizationInfo; ri != nil {
		resync = &client.ResyncInfo{RAND: ri.Rand, AUTS: ri.Auts}
	}

	// 1+2. Mint AV via UDM.
	av, err := h.udm.GenerateAuthData(r.Context(), req.SupiOrSuci, req.ServingNetworkName, resync)
	if err != nil {
		switch {
		case errors.Is(err, client.ErrNotFound):
			// TS 29.509 V19.5.0 Tables 6.1.3.2.3.1-3 and 6.1.7.3-1:
			// USER_NOT_FOUND is a 404 response. 403 is reserved for a UE
			// that exists but is not allowed to authenticate (for example,
			// AUTHENTICATION_REJECTED or SERVING_NETWORK_NOT_AUTHORIZED).
			h.writeProblem(w, http.StatusNotFound, causeUserNotFound, "no subscription for "+req.SupiOrSuci)
		case errors.Is(err, client.ErrNotImplemented):
			h.writeProblem(w, http.StatusNotImplemented, causeNotImplemented, "UDM signalled 501: "+err.Error())
		default:
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		}
		return
	}
	if av.AvType == "EAP_AKA_PRIME" {
		h.postEAPAKAPrime(w, r, req.SupiOrSuci, req.ServingNetworkName, av)
		return
	}
	if av.AvType != "5G_HE_AKA" {
		h.writeProblem(w, http.StatusNotImplemented, causeNotImplemented,
			"Phase 1 only handles 5G_HE_AKA / EAP_AKA_PRIME from UDM; got "+av.AvType)
		return
	}

	// 3. HXRES* = SHA-256(RAND || XRES*)[0:16]
	hxresStar, err := auth.ComputeHXRES_Star(av.RAND, av.XresStar)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}

	// 4. K_SEAF = ConvA6(K_AUSF, SN-Name)
	kseaf, err := auth.DeriveKSEAF(av.KAUSF, req.ServingNetworkName)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}

	// 5. Persist AuthCtx in UDSF with TTL.
	rec := authCtxRecord{
		Supi:     req.SupiOrSuci,
		XresStar: av.XresStar,
		KAUSF:    av.KAUSF,
		KSEAF:    kseaf,
		SnName:   req.ServingNetworkName,
	}
	blob, err := json.Marshal(rec)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode AuthCtx: "+err.Error())
		return
	}
	if err := h.state.PutRecord(r.Context(), udsfRealm, udsfStorage, req.SupiOrSuci, state.Record{
		Body:        blob,
		ContentType: "application/json",
		TTL:         time.Now().Add(authCtxTTL),
		SchemaID:    "ausf-auth-ctx-v1",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist AuthCtx: "+err.Error())
		return
	}

	// 6. Return UEAuthenticationCtx{ 5gAuthData{RAND, AUTN, HXRES*}, _links }.
	supiEsc := url.PathEscape(req.SupiOrSuci)
	confirmHref := "/nausf-auth/v1/ue-authentications/" + supiEsc + "/5g-aka-confirmation"
	ctx := gen.UEAuthenticationCtx{
		AuthType: "5G_AKA",
		N5gAuthData: &gen.Av5gAka{
			Rand:      av.RAND,
			Autn:      av.AUTN,
			HxresStar: hxresStar,
		},
		UnderscoreLinks: map[string]struct {
			Href *string `json:"href,omitempty"`
		}{
			"5g-aka": {Href: &confirmHref},
		},
		ServingNetworkName: &req.ServingNetworkName,
	}
	w.Header().Set("Location", confirmHref)
	h.writeJSON(w, http.StatusCreated, ctx)
}

// PutAuthConfirmation implements TS 29.509 §5.2.2.2.2 (5G AKA — PUT
// /5g-aka-confirmation; RES* verification step in the Authenticate
// service operation).
func (h *Handlers) PutAuthConfirmation(w http.ResponseWriter, r *http.Request, authCtxId string) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var conf gen.ConfirmationData
	if err := json.NewDecoder(r.Body).Decode(&conf); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode ConfirmationData: "+err.Error())
		return
	}

	rec, err := h.state.GetRecord(r.Context(), udsfRealm, udsfStorage, authCtxId)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeContextExpired, "auth context expired or unknown")
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	var ctxRec authCtxRecord
	if err := json.Unmarshal(rec.Body, &ctxRec); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode AuthCtx: "+err.Error())
		return
	}

	// EAP-AKA' confirmation carries an EAP-Response/AKA'-Challenge
	// rather than a RES* (TS 29.509 §6.1.6.2.6).
	if ctxRec.EAP {
		if conf.EapPayload == nil || len(*conf.EapPayload) == 0 {
			h.writeProblem(w, http.StatusBadRequest, causeBadParam, "eapPayload required for EAP-AKA' confirmation")
			return
		}
		h.confirmEAPAKAPrime(w, r, authCtxId, &ctxRec, *conf.EapPayload)
		return
	}

	if conf.ResStar == nil || len(*conf.ResStar) != 16 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "resStar must be 16 bytes")
		return
	}
	success := auth.ResMatchesXres(*conf.ResStar, ctxRec.XresStar)

	// One-shot context: delete regardless of success / failure.
	if err := h.state.DeleteRecord(r.Context(), udsfRealm, udsfStorage, authCtxId); err != nil &&
		!errors.Is(err, state.ErrNotFound) {
		h.logger.Warn("ausf: delete AuthCtx", "supi", ctxRec.Supi, "err", err)
	}

	// Post AuthEvent to UDM (best-effort — audit, not gating).
	if err := h.udm.ConfirmAuth(r.Context(), ctxRec.Supi, ctxRec.SnName, h.id, success); err != nil {
		h.logger.Warn("ausf: ConfirmAuth to UDM failed", "supi", ctxRec.Supi, "err", err)
	}

	authResult := gen.AUTHENTICATIONSUCCESS
	if !success {
		authResult = gen.AUTHENTICATIONFAILURE
	}
	supi := common.Supi(ctxRec.Supi)
	resp := gen.ConfirmationDataResponse{
		AuthResult: authResult,
		Supi:       &supi,
	}
	if success {
		kseaf := append([]byte(nil), ctxRec.KSEAF...)
		resp.Kseaf = &kseaf
	}
	h.writeJSON(w, http.StatusOK, resp)
}

// --- response helpers ---

func (h *Handlers) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Error("ausf: encode response", "err", err)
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
		h.logger.Error("ausf: encode ProblemDetails", "err", err)
	}
}
