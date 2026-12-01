// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// callback.go — the AMF-side consumer of the UDM's
// DeregistrationNotification (TS 29.503 §5.3.2.3.2): the UDM POSTs a
// DeregistrationData body to the per-UE deregCallbackUri this AMF
// registered. The reason maps onto the AMF's network-initiated
// de-registration machinery (TS 23.502 §4.2.2.3.3):
//
//	UE_INITIAL_REGISTRATION,               → local context release only:
//	5GS_TO_EPS_MOBILITY*                     the UE is already served
//	                                         elsewhere; no NAS toward it
//	                                         (TS 23.502 §4.2.2.2.2 — the
//	                                         old AMF removes the context)
//	REREGISTRATION_REQUIRED,               → MT DEREGISTRATION REQUEST
//	UE_REGISTRATION_AREA_CHANGE              with re-registration required
//	                                         (TS 24.501 §9.11.3.20 bit 3)
//	SUBSCRIPTION_WITHDRAWN,                → MT DEREGISTRATION REQUEST,
//	OPERATOR_DETERMINED_BARRING              re-registration NOT required
//
// CM-IDLE composition: DispatchNetworkDeregistration requires
// CM-CONNECTED (paging-then-send is not built — gmm.ErrUEInCMIdle).
// The spec's outcome is "UE deregistered" regardless of reachability,
// so on ErrUEInCMIdle the consumer falls back to
// DispatchLocalDeregistration — the same tombstone + SBI cleanup as
// the TS 24.501 §5.3.7 implicit de-registration expiry. The 5GMM cause
// IE is omitted on the NAS DEREGISTRATION REQUEST (it is optional,
// §5.5.2.3.1; no UDM-reason→5GMM-cause table is normatively defined).
package nudm

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	uecmgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_uecm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// DeregDispatcher is the gmm surface the callback consumer drives.
// Implemented by *gmm.Dispatcher; declared locally so tests can fake
// the CM-CONNECTED / CM-IDLE split.
type DeregDispatcher interface {
	// DispatchNetworkDeregistration sends the MT DEREGISTRATION
	// REQUEST (TS 24.501 §5.5.2.3.1) — returns gmm.ErrUEInCMIdle for
	// an unreachable UE.
	DispatchNetworkDeregistration(ctx context.Context, supi string, rereg bool, cause uint8) error
	// DispatchLocalDeregistration tombstones a UE context without NAS
	// signalling (takeover / CM-IDLE fallback). amfUeNgapID pins the
	// exact context (0 = resolve via the SUPI index).
	DispatchLocalDeregistration(ctx context.Context, supi string, amfUeNgapID int64) error
}

// CallbackRouter builds the handler tree the app mounts at
// DeregCallbackPath on the AMF's SBI listener:
//
//	POST {DeregCallbackPath}/{supi}/{ctxId}  ← UDM DeregistrationNotification
//
// ctxId is the AMF_UE_NGAP_ID the client folded into the
// deregCallbackUri at registration time — it scopes local teardown to
// the registration the notification was minted for (on takeover the
// SUPI index already points at the successor context).
func CallbackRouter(disp DeregDispatcher, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	r := chi.NewRouter()
	r.Post("/{supi}/{ctxId}", func(w http.ResponseWriter, req *http.Request) {
		handleDeregNotification(w, req, disp, logger)
	})
	return r
}

// handleDeregNotification consumes one DeregistrationNotification. On
// success the consumer answers 204 No Content (TS 29.503 §5.3.2.3.2
// step 2a; the DeregistrationResponseBody feature is not negotiated).
func handleDeregNotification(w http.ResponseWriter, req *http.Request, disp DeregDispatcher, logger *slog.Logger) {
	supi := chi.URLParam(req, "supi")
	ctxID, err := strconv.ParseInt(chi.URLParam(req, "ctxId"), 10, 64)
	if err != nil || ctxID <= 0 {
		http.Error(w, "callback URI: bad context id", http.StatusBadRequest)
		return
	}
	if disp == nil {
		http.Error(w, "gmm dispatcher not wired", http.StatusServiceUnavailable)
		return
	}
	var data uecmgen.DeregistrationData
	if err := json.NewDecoder(req.Body).Decode(&data); err != nil {
		http.Error(w, "decode DeregistrationData: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !data.DeregReason.Valid() {
		http.Error(w, "unknown deregReason "+string(data.DeregReason), http.StatusBadRequest)
		return
	}

	var (
		localOnly bool
		rereg     bool
	)
	switch data.DeregReason {
	case uecmgen.UEINITIALREGISTRATION,
		uecmgen.N5GSTOEPSMOBILITY,
		uecmgen.N5GSTOEPSMOBILITYUEINITIALREGISTRATION:
		localOnly = true
	case uecmgen.REREGISTRATIONREQUIRED, uecmgen.UEREGISTRATIONAREACHANGE:
		rereg = true
	default: // SUBSCRIPTION_WITHDRAWN, OPERATOR_DETERMINED_BARRING, ...
		rereg = false
	}

	err = func() error {
		if localOnly {
			return disp.DispatchLocalDeregistration(req.Context(), supi, ctxID)
		}
		err := disp.DispatchNetworkDeregistration(req.Context(), supi, rereg, 0)
		if errors.Is(err, gmm.ErrUEInCMIdle) {
			// CM-IDLE fallback — see the package comment.
			logger.Info("amf: UDM dereg-notify for CM-IDLE UE; falling back to local implicit de-registration",
				"supi", supi, "deregReason", string(data.DeregReason))
			return disp.DispatchLocalDeregistration(req.Context(), supi, ctxID)
		}
		return err
	}()

	switch {
	case err == nil:
		logger.Info("amf: UDM dereg-notify consumed",
			"supi", supi, "deregReason", string(data.DeregReason), "localOnly", localOnly, "rereg", rereg)
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, state.ErrNotFound):
		// The UE is not registered on this AMF set (already gone, or
		// a stale notification). The spec's outcome — deregistered —
		// already holds; consume idempotently.
		logger.Info("amf: UDM dereg-notify for unknown UE (already deregistered)",
			"supi", supi, "deregReason", string(data.DeregReason))
		w.WriteHeader(http.StatusNoContent)
	default:
		logger.Warn("amf: UDM dereg-notify failed",
			"supi", supi, "deregReason", string(data.DeregReason), "err", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
