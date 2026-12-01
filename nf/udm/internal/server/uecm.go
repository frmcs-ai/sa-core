// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"

	"github.com/go-chi/chi/v5"

	openapi_types "github.com/oapi-codegen/runtime/types"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	uecmgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_uecm"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/client"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// UECMStore is the narrow UDR contract the UECM handlers need. The
// AMF/SMSF registration context lives in the UDR (not pod-local) so any
// UDM replica can answer and drive the dereg-notification.
type UECMStore interface {
	GetAmfContext(ctx context.Context, supi string) ([]byte, error)
	PutAmfContext(ctx context.Context, supi string, raw []byte) error
	DeleteAmfContext(ctx context.Context, supi string) error
	GetSmsfContext(ctx context.Context, supi string) ([]byte, error)
	PutSmsfContext(ctx context.Context, supi string, raw []byte) error
	DeleteSmsfContext(ctx context.Context, supi string) error
}

// UECMHandlers implements the Nudm_UECM ServerInterface (TS 29.503
// §5.3): serving-AMF + serving-SMSF registration tracking backed by
// the UDR.
type UECMHandlers struct {
	udr    UECMStore
	notify *http.Client
	logger *slog.Logger
}

// NewUECM constructs the UECM handlers. The notify client is used for
// the best-effort DeregistrationNotification push to a superseded AMF
// and for the operator-triggered UDM-initiated NW deregistration.
func NewUECM(udr UECMStore, logger *slog.Logger) *UECMHandlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &UECMHandlers{
		udr:    udr,
		notify: &http.Client{Timeout: config.OperatorDuration("HTTP_NOTIFY_TIMEOUT")},
		logger: logger,
	}
}

// UECMRouter mounts the Nudm_UECM paths; the app mounts it under
// /nudm-uecm/v1.
func UECMRouter(h *UECMHandlers) http.Handler {
	r := chi.NewRouter()
	return uecmgen.HandlerFromMux(h, r)
}

// Registration implements TS 29.503 §5.3.2.2.2. The AMF registers as
// the serving AMF for the UE. If a *different* AMF was already
// registered, the UDM stores the new registration and pushes a
// DeregistrationNotification (§5.3.2.3.2) to the old AMF's
// deregCallbackUri so it releases its context.
func (h *UECMHandlers) Registration(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "read body: "+err.Error())
		return
	}
	var reg uecmgen.Amf3GppAccessRegistration
	if err := json.Unmarshal(raw, &reg); err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "decode Amf3GppAccessRegistration: "+err.Error())
		return
	}
	if reg.AmfInstanceId == (openapi_types.UUID{}) || reg.DeregCallbackUri == "" {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "amfInstanceId and deregCallbackUri are mandatory")
		return
	}

	// Read any prior registration BEFORE overwriting — the
	// DeregistrationNotification goes to that AMF.
	var prev *uecmgen.Amf3GppAccessRegistration
	if prevRaw, gErr := h.udr.GetAmfContext(r.Context(), ueId); gErr == nil {
		var p uecmgen.Amf3GppAccessRegistration
		if json.Unmarshal(prevRaw, &p) == nil {
			prev = &p
		}
	} else if !errors.Is(gErr, client.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", gErr.Error())
		return
	}

	if err := h.udr.PutAmfContext(r.Context(), ueId, raw); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}

	// Takeover: a different AMF was serving this UE — notify it.
	// "Deregistration notification shall not be sent if the
	// nfInstanceId of the AMF initiating registration is same as the
	// old AMF already registered in UDM" (TS 29.503 §5.3.2.3.2).
	if prev != nil && prev.AmfInstanceId != reg.AmfInstanceId {
		h.notifyOldAMF(prev.DeregCallbackUri, ueId, uecmgen.UEINITIALREGISTRATION)
		h.logger.Info("udm: uecm AMF takeover",
			"supi", ueId, "oldAmf", prev.AmfInstanceId, "newAmf", reg.AmfInstanceId)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(raw)
		return
	}

	// First registration or same AMF re-registering.
	if prev == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(raw)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// notifyOldAMF sends a best-effort DeregistrationNotification
// (TS 29.503 §5.3.2.3.2) to the superseded AMF's callback URI. Fire and
// forget — the takeover has already been committed to the UDR, and the
// old AMF also learns of the loss over N2; this push is an optimization.
func (h *UECMHandlers) notifyOldAMF(callbackURI, supi string, reason uecmgen.DeregistrationDataDeregReason) {
	if err := h.pushDeregNotification(context.Background(), callbackURI, reason); err != nil {
		h.logger.Warn("udm: uecm dereg-notify failed", "supi", supi, "uri", callbackURI, "err", err)
		return
	}
	h.logger.Info("udm: uecm dereg-notify delivered", "supi", supi, "reason", string(reason))
}

// pushDeregNotification POSTs a DeregistrationData body (TS 29.503
// §6.2.6.2.5) to a registered deregCallbackUri. accessType is always
// 3GPP_ACCESS — this core registers 3GPP-access contexts only, and the
// attribute "shall be present in Deregistration Notifications sent to
// the AMF" (§6.2.6.2.5).
func (h *UECMHandlers) pushDeregNotification(ctx context.Context, callbackURI string, reason uecmgen.DeregistrationDataDeregReason) error {
	at := common.N3GPPACCESS
	body, err := json.Marshal(uecmgen.DeregistrationData{
		DeregReason: reason,
		AccessType:  &at,
	})
	if err != nil {
		return fmt.Errorf("encode DeregistrationData: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, callbackURI, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build dereg-notify: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.notify.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	// §5.3.2.3.2: on success the consumer answers 204 (or 200 with the
	// DeregistrationResponseBody feature, not negotiated here).
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("dereg-notify status %d", resp.StatusCode)
	}
	return nil
}

// GetAmf3gppAccess implements TS 29.503 §5.3.2.5.2 (Get). Forwards the
// UDR's stored registration.
func (h *UECMHandlers) GetAmf3gppAccess(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	raw, err := h.udr.GetAmfContext(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no serving AMF for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// Update3GppRegistration implements the AMF deregistration operation in
// TS 29.503 V19.6.0 §5.3.2.4.2. The operation is PATCH, not DELETE: after
// the requesting AMF's GUAMI has been matched, the UDM sets purgeFlag in
// the existing Amf3GppAccessRegistration and retains that resource.
func (h *UECMHandlers) Update3GppRegistration(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/merge-patch+json" {
		h.writeProblem(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE",
			"Content-Type must be application/merge-patch+json")
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "read body: "+err.Error())
		return
	}
	var modification uecmgen.Amf3GppAccessRegistrationModification
	if err := json.Unmarshal(raw, &modification); err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT",
			"decode Amf3GppAccessRegistrationModification: "+err.Error())
		return
	}
	// TS 29.503 §6.2.6.2.7: guami is mandatory; for the
	// Deregistration service operation purgeFlag shall be present with
	// value true.
	requestScope, ok := guamiModificationScope(modification.Guami)
	if !ok {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "guami is missing or malformed")
		return
	}
	if modification.PurgeFlag == nil || !*modification.PurgeFlag {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT",
			"purgeFlag shall be present with value true for AMF deregistration")
		return
	}

	storedRaw, err := h.udr.GetAmfContext(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no serving AMF for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}
	var stored uecmgen.Amf3GppAccessRegistration
	if err := json.Unmarshal(storedRaw, &stored); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE",
			"decode stored Amf3GppAccessRegistration: "+err.Error())
		return
	}
	storedScope, ok := guamiModificationScope(stored.Guami)
	if !ok {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE",
			"stored Amf3GppAccessRegistration has malformed guami")
		return
	}
	if requestScope != storedScope {
		// §5.3.2.4.2 requires 403 when the received GUAMI does not
		// match. Per §6.2.6.2.7, matching covers MCC, MNC, AMF Region
		// ID and AMF Set ID; the six-bit AMF Pointer is deliberately
		// excluded because members of an AMF Set share the context.
		h.writeProblem(w, http.StatusForbidden, "UNSPECIFIED",
			"received GUAMI does not match the stored AMF registration")
		return
	}

	// Apply the one supported merge-patch member to the original JSON
	// object instead of re-marshalling the narrowed Go model. This keeps
	// every standardized or forward-compatible registration attribute
	// that this implementation does not otherwise inspect.
	var resource map[string]json.RawMessage
	if err := json.Unmarshal(storedRaw, &resource); err != nil || resource == nil {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE",
			"stored Amf3GppAccessRegistration is not a JSON object")
		return
	}
	resource["purgeFlag"] = json.RawMessage("true")
	updatedRaw, err := json.Marshal(resource)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "encode patched registration: "+err.Error())
		return
	}
	if err := h.udr.PutAmfContext(r.Context(), ueId, updatedRaw); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// guamiModificationScope returns the exact GUAMI fields TS 29.503
// §6.2.6.2.7 requires the UDM to compare for a PATCH: PLMN, AMF Region ID
// and AMF Set ID. TS 23.003 §2.10.1 lays amfId out as 8 region bits,
// 10 set bits and 6 pointer bits, so clearing the low six bits excludes
// only the AMF Pointer.
func guamiModificationScope(g uecmgen.Guami) (string, bool) {
	if g.PlmnId.Mcc == "" || g.PlmnId.Mnc == "" {
		return "", false
	}
	amfID, err := hex.DecodeString(g.AmfId)
	if err != nil || len(amfID) != 3 {
		return "", false
	}
	amfID[2] &= 0xc0
	return g.PlmnId.Mcc + ":" + g.PlmnId.Mnc + ":" + hex.EncodeToString(amfID), true
}

// --- SMSF registration (3GPP access) ---

// SmsfRegistration3GppAccess implements TS 29.503 §5.3.2.2.5 (SMSF
// Registration for 3GPP Access): create (201) or update (200) the
// serving-SMSF registration, answering with the SmsfRegistration
// representation either way.
func (h *UECMHandlers) SmsfRegistration3GppAccess(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "read body: "+err.Error())
		return
	}
	var reg uecmgen.SmsfRegistration
	if err := json.Unmarshal(raw, &reg); err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "decode SmsfRegistration: "+err.Error())
		return
	}
	// Table 6.2.6.2.6-1: smsfInstanceId and plmnId are mandatory.
	if reg.SmsfInstanceId == (openapi_types.UUID{}) || reg.PlmnId.Mcc == "" || reg.PlmnId.Mnc == "" {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "smsfInstanceId and plmnId are mandatory")
		return
	}

	_, gErr := h.udr.GetSmsfContext(r.Context(), ueId)
	existed := gErr == nil
	if gErr != nil && !errors.Is(gErr, client.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", gErr.Error())
		return
	}
	if err := h.udr.PutSmsfContext(r.Context(), ueId, raw); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}

	h.logger.Info("udm: uecm SMSF registration",
		"supi", ueId, "smsf", reg.SmsfInstanceId, "updated", existed)
	w.Header().Set("Content-Type", "application/json")
	if existed {
		w.WriteHeader(http.StatusOK)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
	_, _ = w.Write(raw)
}

// GetSmsf3gppAccess implements TS 29.503 §5.3.2.5.5 (SmsfRegistration
// Information Retrieval for 3GPP Access).
func (h *UECMHandlers) GetSmsf3gppAccess(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	raw, err := h.udr.GetSmsfContext(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no serving SMSF for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// SmsfDeregistration3GppAccess implements TS 29.503 §5.3.2.4.5 (SMSF
// Deregistration for 3GPP Access). Idempotent — §5.3.2.4.5 answers
// "204 No Content" and a UE with no current SMSF is a no-op.
func (h *UECMHandlers) SmsfDeregistration3GppAccess(w http.ResponseWriter, r *http.Request, ueId common.Supi) {
	if err := h.udr.DeleteSmsfContext(r.Context(), ueId); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}
	h.logger.Info("udm: uecm SMSF deregistration", "supi", ueId)
	w.WriteHeader(http.StatusNoContent)
}

// --- operator trigger: UDM-initiated NW deregistration ---

// UECMAdminRouter builds the /debug/udm handler mounted on the probe
// port — the operator trigger for the UDM-initiated NW deregistration
// (TS 29.503 §5.3.2.3.2, e.g. subscription withdrawn). Same
// runtime-management convention as the AMF's /debug/amf surface.
//
//	POST /debug/udm/deregister {"supi": "imsi-...",
//	                            "reason": "SUBSCRIPTION_WITHDRAWN"}
//	  → DeregistrationNotification to the registered AMF's
//	    deregCallbackUri; on delivery the stored AMF registration is
//	    removed. reason defaults to SUBSCRIPTION_WITHDRAWN; any
//	    DeregistrationReason value from TS 29.503 §6.2.6.3.3 that the
//	    narrowed codec carries is accepted.
func UECMAdminRouter(h *UECMHandlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/deregister", h.adminDeregister)
	return r
}

// adminDeregister drives one UDM-initiated NW deregistration. Unlike
// the takeover push (best-effort, fire-and-forget), the operator
// trigger is synchronous: the caller learns whether the AMF consumed
// the notification. On success this operator-only workflow removes the
// stored AMF registration. It is distinct from the standardized AMF
// PATCH above, which sets purgeFlag and retains the resource.
func (h *UECMHandlers) adminDeregister(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Supi   string `json:"supi"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Supi == "" {
		http.Error(w, "body must include \"supi\"", http.StatusBadRequest)
		return
	}
	reason := uecmgen.DeregistrationDataDeregReason(body.Reason)
	if body.Reason == "" {
		reason = uecmgen.SUBSCRIPTIONWITHDRAWN
	} else if !reason.Valid() {
		http.Error(w, "unknown DeregistrationReason "+body.Reason, http.StatusBadRequest)
		return
	}

	raw, err := h.udr.GetAmfContext(r.Context(), body.Supi)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			http.Error(w, "no serving AMF registered for "+body.Supi, http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var reg uecmgen.Amf3GppAccessRegistration
	if err := json.Unmarshal(raw, &reg); err != nil {
		http.Error(w, "stored registration undecodable: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if err := h.pushDeregNotification(r.Context(), reg.DeregCallbackUri, reason); err != nil {
		h.logger.Warn("udm: admin dereg-notify failed",
			"supi", body.Supi, "uri", reg.DeregCallbackUri, "err", err)
		http.Error(w, "dereg-notify: "+err.Error(), http.StatusBadGateway)
		return
	}
	if err := h.udr.DeleteAmfContext(r.Context(), body.Supi); err != nil {
		h.logger.Warn("udm: admin dereg — registration delete failed (notification already delivered)",
			"supi", body.Supi, "err", err)
	}
	h.logger.Info("udm: UDM-initiated NW deregistration notified",
		"supi", body.Supi, "amf", reg.AmfInstanceId, "reason", string(reason))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"status":"notified"}` + "\n"))
}

func (h *UECMHandlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
