// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// admin.go — the AMF's operator/debug trigger surface for
// network-initiated 5GMM procedures, mounted on the probe router
// under /debug/amf (same runtime-management convention as the
// oam/logger /debug/log endpoint).
//
//	POST /debug/amf/guti-reallocate  {"supi": "imsi-..."}
//	  → Configuration Update Command carrying a new 5G-GUTI, ack
//	    requested (TS 24.501 §5.4.4.2).
//
//	POST /debug/amf/deregister  {"supi": "imsi-...",
//	                             "reregistrationRequired": false,
//	                             "cause": 0}
//	  → network-initiated de-registration (TS 24.501 §5.5.2.3.1).
//
//	POST /debug/amf/an-release  {"supi": "imsi-..."}
//	  → AMF-initiated AN Release (TS 23.502 §4.2.6 step 1
//	    alternative): the same persist → SMF-UP-deactivate →
//	    UE CONTEXT RELEASE COMMAND sequence the RAN-requested path
//	    runs, skipping the §8.3.2 request leg.
//
// CM-IDLE handling: guti-reallocate and deregister compose
// page-then-send (TS 24.501 §5.4.4.1) — the procedure is queued on
// the UECtx, the UE paged (or notified over non-3GPP access), and the
// endpoint answers 202 {"status":"queued-paging"}; the procedure runs
// when the UE's SERVICE REQUEST arrives. an-release still refuses a
// CM-IDLE UE with 409 — there is no AN to release.
package amf

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// adminRouter builds the /debug/amf handler. disp may be nil (the AMF
// runs without an AUSF / gmm dispatcher) — every request then answers
// 503.
func adminRouter(disp *gmm.Dispatcher) http.Handler {
	r := chi.NewRouter()
	r.Post("/guti-reallocate", func(w http.ResponseWriter, req *http.Request) {
		if disp == nil {
			http.Error(w, "gmm dispatcher not wired", http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Supi string `json:"supi"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body.Supi == "" {
			http.Error(w, "body must be {\"supi\": \"...\"}", http.StatusBadRequest)
			return
		}
		writeAdminResult(w, disp.DispatchGUTIReallocationOrQueue(req.Context(), body.Supi))
	})
	r.Post("/deregister", func(w http.ResponseWriter, req *http.Request) {
		if disp == nil {
			http.Error(w, "gmm dispatcher not wired", http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Supi                   string `json:"supi"`
			ReregistrationRequired bool   `json:"reregistrationRequired"`
			Cause                  uint8  `json:"cause"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body.Supi == "" {
			http.Error(w, "body must include \"supi\"", http.StatusBadRequest)
			return
		}
		writeAdminResult(w, disp.DispatchNetworkDeregistrationOrQueue(
			req.Context(), body.Supi, body.ReregistrationRequired, body.Cause))
	})
	r.Post("/an-release", func(w http.ResponseWriter, req *http.Request) {
		if disp == nil {
			http.Error(w, "gmm dispatcher not wired", http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Supi string `json:"supi"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body.Supi == "" {
			http.Error(w, "body must be {\"supi\": \"...\"}", http.StatusBadRequest)
			return
		}
		writeAdminResult(w, disp.DispatchANReleaseBySUPI(req.Context(), body.Supi))
	})
	return r
}

// writeAdminResult maps the dispatcher error surface onto HTTP:
// unknown SUPI → 404, CM-IDLE queued (page-then-send composed per
// TS 24.501 §5.4.4.1) → 202 {"status":"queued-paging"}, CM-IDLE
// refused (AN release — nothing to release) → 409, a duplicate queue
// attempt → 409, anything else → 500.
func writeAdminResult(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"initiated"}` + "\n"))
	case errors.Is(err, gmm.ErrProcedureQueued):
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"queued-paging"}` + "\n"))
	case errors.Is(err, state.ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, gmm.ErrUEInCMIdle), errors.Is(err, gmm.ErrProcedureAlreadyQueued):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
