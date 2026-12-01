// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the Nudm_UEAU ServerInterface generated
// from codecs/api/sbi/REL19/TS29503_Nudm_UEAU.yaml. The handlers
// orchestrate: pull AuthSub from UDR, bump SQN, mint AV via auth,
// patch SQN back, return AuthenticationInfoResult.
package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"

	"github.com/go-chi/chi/v5"
	openapi_types "github.com/oapi-codegen/runtime/types"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_ueau"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/auth"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/sidf"
)

// Cause strings per TS 29.503 §6.3.7 + TS 29.500 §5.2.7.
const (
	causeUserNotFound   = "USER_NOT_FOUND"
	causeBadParam       = "MANDATORY_IE_INCORRECT"
	causeNotImplemented = "NOT_IMPLEMENTED"
	causeInternal       = "SYSTEM_FAILURE"
	causeReSyncNeeded   = "RESYNC_REQUIRED" // not minted in Phase 1 — re-sync flow deferred
)

// UDR is the narrow contract the handlers need; satisfied in
// production by *client.UDR and in tests by an inline mock.
type UDR interface {
	GetAuthSubscription(ctx context.Context, supi string) (client.AuthSub, error)
	PutSQN(ctx context.Context, supi, sqnHex string) error
	// PutAuthEvent persists the confirmed authentication result for
	// (supi, servingNetworkName) — the auth-events resource storage
	// (TS 29.503 §6.3.3.3), one AuthEvent per UE per serving network.
	PutAuthEvent(ctx context.Context, supi, servingNetworkName string, rawEvent []byte) error
}

// Handlers implements the generated ServerInterface.
type Handlers struct {
	udr    UDR
	sidf   *sidf.Deconcealer
	logger *slog.Logger
}

// New constructs a Handlers. dec is the SIDF de-concealer (TS 33.501
// §6.12.2); it may be nil, in which case only null-scheme SUCIs and
// bare SUPIs resolve.
func New(udr UDR, dec *sidf.Deconcealer, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	if dec == nil {
		dec = sidf.New(nil)
	}
	return &Handlers{udr: udr, sidf: dec, logger: logger}
}

// Router mounts the generated handler tree on a chi.Router.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	return gen.HandlerFromMux(h, r)
}

// --- ServerInterface ---

// GenerateAuthData implements TS 29.503 §5.4.2.2.2.
//
// Flow (Phase 1, no re-sync):
//  1. Read AuthSub from UDR.
//  2. If vectorGenerationInHss=true → 501 NOT_IMPLEMENTED (legacy
//     HSS path is out of scope).
//  3. If req.ResynchronizationInfo != nil → 501 NOT_IMPLEMENTED.
//  4. Bump SQN floor by 1.
//  5. Mint AV via auth.Mint().
//  6. PATCH new SQN back to UDR.
//  7. Return AuthenticationInfoResult{AuthType=5G_AKA, AV=...}.
func (h *Handlers) GenerateAuthData(w http.ResponseWriter, r *http.Request, supiOrSuci string) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var req gen.AuthenticationInfoRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode AuthenticationInfoRequest: "+err.Error())
		return
	}
	if req.ServingNetworkName == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "servingNetworkName is required")
		return
	}
	// SIDF: de-conceal a SUCI to the SUPI (TS 33.501 §6.12.2) before
	// the subscription lookup. A bare SUPI passes through unchanged.
	supi := supiOrSuci
	if resolved, err := h.sidf.Deconceal(supiOrSuci); err == nil {
		supi = resolved
	} else if !errors.Is(err, sidf.ErrNotSUCI) {
		h.writeProblem(w, http.StatusForbidden, causeBadParam, "SUCI de-conceal: "+err.Error())
		return
	}

	sub, err := h.udr.GetAuthSubscription(r.Context(), supi)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusForbidden, causeUserNotFound, "no subscription for "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	if sub.VectorGenerationInHss {
		h.writeProblem(w, http.StatusNotImplemented, causeNotImplemented, "Phase 1: HSS-side AV generation is deferred")
		return
	}
	if sub.AuthenticationMethod != "5G_AKA" && sub.AuthenticationMethod != "EAP_AKA_PRIME" {
		h.writeProblem(w, http.StatusNotImplemented, causeNotImplemented,
			"supported methods: 5G_AKA, EAP_AKA_PRIME; got "+sub.AuthenticationMethod)
		return
	}
	eapAkaPrime := sub.AuthenticationMethod == "EAP_AKA_PRIME"

	k, err := hex.DecodeString(sub.EncPermanentKey)
	if err != nil || len(k) != 16 {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"K must be 32-hex-chars (Phase 1 no-op encryption)")
		return
	}
	opc, err := hex.DecodeString(sub.EncOpcKey)
	if err != nil || len(opc) != 16 {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"OPc must be 32-hex-chars (Phase 1 no-op encryption)")
		return
	}
	amf, err := hex.DecodeString(sub.AuthenticationManagementField)
	if err != nil || len(amf) != 2 {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"AMF must be 4-hex-chars (2 bytes)")
		return
	}

	// Choose the SQN for this AV. Normally bump the persisted floor by
	// 1. On a sync failure the AUSF re-sends the request carrying
	// ResynchronizationInfo (RAND + AUTS); the UDM recovers SQN_MS from
	// the AUTS (TS 33.102 §6.3.5 / §C.3.2), verifies its MAC-S, and
	// re-bases the counter to SQN_MS + 1 so the fresh AV is in the
	// window the USIM expects.
	sqnSeedHex := sub.SqnHex
	if ri := req.ResynchronizationInfo; ri != nil {
		sqnMS, rErr := auth.Resync(k, opc, ri.Rand, ri.Auts)
		if rErr != nil {
			if errors.Is(rErr, auth.ErrResyncMAC) {
				h.writeProblem(w, http.StatusForbidden, causeBadParam, "re-sync: AUTS MAC-S verification failed")
				return
			}
			h.writeProblem(w, http.StatusBadRequest, causeBadParam, "re-sync: "+rErr.Error())
			return
		}
		sqnSeedHex = hex.EncodeToString(sqnMS)
	}

	// Bump the seed SQN by 1. SQN is a 48-bit big-endian hex string.
	newSqn, newSqnHex, err := bumpSQN(sqnSeedHex)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}

	inputs := auth.Inputs{K: k, OPc: opc, AMF: amf, SQN: newSqn, SnName: req.ServingNetworkName}

	if eapAkaPrime {
		// TS 33.501 Annex F / RFC 9048 §3.3 — the AMF-separation bit
		// (AMF octet-0 bit 7) MUST be set for EAP-AKA'.
		inputs.AMF = []byte{amf[0] | 0x80, amf[1]}
		av, err := auth.MintEAPAKAPrime(inputs)
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "mint EAP-AKA' AV: "+err.Error())
			return
		}
		if err := h.udr.PutSQN(r.Context(), supi, newSqnHex); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist SQN: "+err.Error())
			return
		}
		result := gen.AuthenticationInfoResult{
			AuthType: gen.AuthType("EAP_AKA_PRIME"),
			AuthenticationVector: &gen.AuthenticationVector{
				AvType:  gen.AuthenticationVectorAvType("EAP_AKA_PRIME"),
				Rand:    av.RAND,
				Autn:    av.AUTN,
				CkPrime: pPtrBytes(av.CKPrime),
				IkPrime: pPtrBytes(av.IKPrime),
				Xres:    pPtrBytes(av.XRES),
			},
			Supi: ptrSupi(supi),
		}
		h.writeJSON(w, http.StatusOK, result)
		return
	}

	av, err := auth.Mint(inputs)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "mint AV: "+err.Error())
		return
	}

	if err := h.udr.PutSQN(r.Context(), supi, newSqnHex); err != nil {
		// SQN persistence failed AFTER we minted: the AV is now
		// invalid in flight. Treat as 500 — the AUSF will retry.
		h.writeProblem(w, http.StatusInternalServerError, causeInternal,
			"persist SQN: "+err.Error())
		return
	}

	avType := gen.AuthenticationVectorAvType("5G_HE_AKA")
	result := gen.AuthenticationInfoResult{
		AuthType: gen.AuthTypeN5GAKA,
		AuthenticationVector: &gen.AuthenticationVector{
			AvType:   avType,
			Rand:     av.RAND,
			Autn:     av.AUTN,
			XresStar: pPtrBytes(av.XresStar),
			Kausf:    pPtrBytes(av.KAUSF),
		},
		Supi: ptrSupi(supi),
	}
	h.writeJSON(w, http.StatusOK, result)
}

// ConfirmAuth implements TS 29.503 §5.4.2.3.2 (Authentication
// Confirmation): the AUSF POSTs the AuthEvent — success AND failure —
// to the UE's auth-events collection (§6.3.3.3) and the UDM persists
// it in the UDR. "There shall be only one individual AuthEvent per UE
// per Serving Network" (§5.4.2.3.2), so the store upserts on
// (supi, servingNetworkName). On success the UDM answers "201 Created"
// with a Location header carrying the URI of the created resource
// (§6.3.3.3.3.1); an unknown SUPI is 404 USER_NOT_FOUND
// (Table 6.3.3.3.3.1-3). The §5.4.2.3.3 removal (PUT with
// authRemovalInd on the individual resource) is not served this cycle.
func (h *Handlers) ConfirmAuth(w http.ResponseWriter, r *http.Request, supi common.Supi) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var ev gen.AuthEvent
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode AuthEvent: "+err.Error())
		return
	}
	// Mandatory IEs per TS 29.503 §6.3.6.2.7 Table 6.3.6.2.7-1:
	// nfInstanceId, success, timeStamp, authType, servingNetworkName.
	if ev.ServingNetworkName == "" || ev.AuthType == "" ||
		ev.TimeStamp.IsZero() || ev.NfInstanceId == (openapi_types.UUID{}) {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"nfInstanceId, timeStamp, authType and servingNetworkName are mandatory")
		return
	}

	// Unknown subscriber → 404 USER_NOT_FOUND (Table 6.3.3.3.3.1-3).
	if _, err := h.udr.GetAuthSubscription(r.Context(), string(supi)); err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeUserNotFound, "no subscription for "+string(supi))
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode AuthEvent: "+err.Error())
		return
	}
	if err := h.udr.PutAuthEvent(r.Context(), string(supi), ev.ServingNetworkName, raw); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist AuthEvent: "+err.Error())
		return
	}

	h.logger.Info("udm: auth event stored",
		"supi", supi,
		"success", ev.Success,
		"authType", ev.AuthType,
		"servingNetworkName", ev.ServingNetworkName,
	)
	// Location of the created individual resource. There being one
	// AuthEvent per (UE, serving network), the serving network name is
	// the natural authEventId.
	w.Header().Set("Location", r.URL.Path+"/"+url.PathEscape(ev.ServingNetworkName))
	h.writeJSON(w, http.StatusCreated, ev)
}

// --- helpers ---

func bumpSQN(currentHex string) (newSQN []byte, newHex string, err error) {
	if currentHex == "" {
		currentHex = "000000000000"
	}
	if len(currentHex) != 12 {
		return nil, "", fmt.Errorf("SQN hex must be 12 chars (48 bits), got %d", len(currentHex))
	}
	n, perr := strconv.ParseUint(currentHex, 16, 64)
	if perr != nil {
		return nil, "", fmt.Errorf("parse SQN hex: %w", perr)
	}
	n++
	out := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		out[i] = byte(n & 0xFF)
		n >>= 8
	}
	hexOut := fmt.Sprintf("%012X", parseSQNBack(out))
	return out, hexOut, nil
}

func parseSQNBack(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

func pPtrBytes(b []byte) *[]byte {
	v := append([]byte(nil), b...)
	return &v
}

func ptrSupi(s string) *common.Supi {
	v := common.Supi(s)
	return &v
}

// --- response writers ---

func (h *Handlers) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Error("udm: encode response", "err", err)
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
		h.logger.Error("udm: encode ProblemDetails", "err", err)
	}
}
