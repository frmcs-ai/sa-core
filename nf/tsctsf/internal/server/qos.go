// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file adds the TSCTSF's Ntsctsf_QoSandTSCAssistance handlers
// (TS 29.565 §5.3.2.2 Create, §5.3.2.4 Delete) alongside the
// TimeSynchronization service. TSC app-sessions live in UDSF
// (realm=tsctsf, storage=tsc-appsessions) so any replica serves the
// Delete for a session a killed peer created.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	qos "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/ntsctsf_qosandtscassistance"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF storage bucket for TSC app-sessions (realm=tsctsf).
const storageTSC = "tsc-appsessions"

// TscSession is the UDSF-persisted TSC application session.
// PCFAppSessID is the Npcf_PolicyAuthorization app-session the create
// fanned out into — persisted so ANY replica can release the PCF side
// on delete (the binding is never pod-local).
type TscSession struct {
	Ctx          qos.TscAppSessionContextData `json:"ctx"`
	PCFAppSessID string                       `json:"pcfAppSessId,omitempty"`
	Created      time.Time                    `json:"created"`
}

// QoSRouter mounts the Ntsctsf_QoSandTSCAssistance paths; the app mounts
// it under /ntsctsf-qos-tscai/v1.
func QoSRouter(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/tsc-appsessions", h.TscCreate)
	r.Post("/tsc-appsessions/{appSessionId}/delete", h.TscDelete)
	return r
}

// TscCreate implements TS 29.565 §5.3.2.2 (QoSandTSCAssistance Create).
func (h *Handlers) TscCreate(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var ctx qos.TscAppSessionContextData
	if err := json.Unmarshal(body, &ctx); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "TscAppSessionContextData decode: "+err.Error())
		return
	}
	if ctx.AfId == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "afId is mandatory")
		return
	}

	// Fan out to the PCF first (TS 29.565 §5.3: the TSCTSF acts as an
	// AF toward Npcf_PolicyAuthorization) so the TSC session is only
	// persisted once the policy side exists. PCF unreachable ⇒ 502.
	pcfID := ""
	if h.pcf != nil {
		var err error
		pcfID, err = h.pcf.CreateAppSession(r.Context(), ascFromTsc(ctx, h.notifURI))
		if err != nil {
			h.writeProblem(w, http.StatusBadGateway, causeUpstream, "PCF app-session create: "+err.Error())
			return
		}
	}

	id := uuid.NewString()
	rec, err := json.Marshal(TscSession{Ctx: ctx, PCFAppSessID: pcfID, Created: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode TSC session: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storageTSC, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		// Roll back the PCF side — an app-session with no owning TSC
		// session would leak policy state.
		if h.pcf != nil && pcfID != "" {
			_ = h.pcf.DeleteAppSession(r.Context(), pcfID)
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist TSC session: "+err.Error())
		return
	}
	h.logger.Info("tsctsf: TSC app-session created",
		"appSessionId", id, "afId", ctx.AfId, "pcfAppSessionId", pcfID)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/ntsctsf-qos-tscai/v1/tsc-appsessions/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(ctx)
}

// TscDelete implements TS 29.565 §5.3.2.4 (QoSandTSCAssistance Delete).
func (h *Handlers) TscDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "appSessionId")
	recData, err := h.st.GetRecord(r.Context(), realm, storageTSC, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown appSessionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read TSC session: "+err.Error())
		return
	}

	// Release the PCF app-session this create fanned out into. The id
	// comes from UDSF, so a replica that never saw the create still
	// tears down the policy side (DeleteAppSession is 404-tolerant).
	var sess TscSession
	if err := json.Unmarshal(recData.Body, &sess); err == nil &&
		h.pcf != nil && sess.PCFAppSessID != "" {
		if err := h.pcf.DeleteAppSession(r.Context(), sess.PCFAppSessID); err != nil {
			h.writeProblem(w, http.StatusBadGateway, causeUpstream, "PCF app-session delete: "+err.Error())
			return
		}
	}

	if err := h.st.DeleteRecord(r.Context(), realm, storageTSC, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete TSC session: "+err.Error())
		return
	}
	h.logger.Info("tsctsf: TSC app-session deleted",
		"appSessionId", id, "pcfAppSessionId", sess.PCFAppSessID)
	w.WriteHeader(http.StatusNoContent)
}

// ascFromTsc maps a TscAppSessionContextData to the TS 29.514
// AppSessionContext (§5.6.2.2) the TSCTSF creates as AF: the UE
// binding parameters (DNN, S-NSSAI, UE IPv4) carry over so the PCF
// can bind the app-session to the UE's PDU session.
func ascFromTsc(ctx qos.TscAppSessionContextData, notifURI string) pa.AppSessionContext {
	afAppID := "tsc-qos-" + ctx.AfId
	req := &pa.AppSessionContextReqData{
		NotifUri: common.Uri(notifURI),
		AfAppId:  &afAppID,
		Dnn:      ctx.Dnn,
	}
	if ctx.Snssai != nil {
		sn := *ctx.Snssai
		req.SliceInfo = &sn
	}
	if ctx.UeIpv4Addr != nil {
		ip := *ctx.UeIpv4Addr
		req.UeIpv4 = &ip
	}
	return pa.AppSessionContext{AscReqData: req}
}
