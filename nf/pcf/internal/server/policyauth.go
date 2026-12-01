// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file implements the PCF's Npcf_PolicyAuthorization handlers
// (TS 29.514 §4.2.2 Create, §4.2.4 Delete) — the AF-facing bookend to
// Npcf_SMPolicyControl in the same PCF. Application-session contexts
// are persisted to UDSF (realm=pcf, storage=app-sessions) so any
// replica can serve the Delete.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF storage bucket for application-session contexts (realm=pcf).
const storageAppSessions = "app-sessions"

// AppSession is the UDSF-persisted application-session context: the
// AF's request plus the authorization this PCF issued. Any replica can
// serve the Delete from it.
type AppSession struct {
	Context pa.AppSessionContext `json:"context"`
	Created time.Time            `json:"created"`
}

// PolicyAuthRouter mounts the Npcf_PolicyAuthorization paths. Mounted
// by the app under /npcf-policyauthorization/v1.
func PolicyAuthRouter(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/app-sessions", h.PostAppSessions)
	r.Patch("/app-sessions/{appSessionId}", h.ModAppSession)
	r.Post("/app-sessions/{appSessionId}/delete", h.DeleteAppSession)
	return r
}

// ModAppSession implements TS 29.514 §4.2.3 — modify the media
// components / AF app id of an existing Individual Application Session
// Context (PATCH, §4.2.3.2). Any replica serves it from UDSF.
func (h *Handlers) ModAppSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "appSessionId")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var upd pa.AppSessionContextUpdateData
	if err := json.Unmarshal(body, &upd); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "AppSessionContextUpdateData decode: "+err.Error())
		return
	}

	recData, err := h.st.GetRecord(r.Context(), realm, storageAppSessions, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown appSessionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read app-session: "+err.Error())
		return
	}
	var sess AppSession
	if err := json.Unmarshal(recData.Body, &sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode app-session: "+err.Error())
		return
	}
	if sess.Context.AscReqData == nil {
		sess.Context.AscReqData = &pa.AppSessionContextReqData{}
	}

	// Merge-patch the modifiable fields (TS 29.514 §5.6.2.5).
	if upd.AfAppId != nil {
		sess.Context.AscReqData.AfAppId = upd.AfAppId
	}
	if upd.MedComponents != nil {
		sess.Context.AscReqData.MedComponents = upd.MedComponents
	}

	rec, err := json.Marshal(sess)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode app-session: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storageAppSessions, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist app-session: "+err.Error())
		return
	}
	h.logger.Info("pcf: app-session context modified", "appSessionId", id)

	// N5 trigger: re-evaluate the session-bound SM Policy Association
	// and UpdateNotify the SMF if the decision changed (updatenotify.go).
	h.triggerReevaluation(r, sess.Context.AscReqData)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(sess.Context)
}

// PostAppSessions implements TS 29.514 §4.2.2 — Individual Application
// Session Context creation.
func (h *Handlers) PostAppSessions(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var asc pa.AppSessionContext
	if err := json.Unmarshal(body, &asc); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "AppSessionContext decode: "+err.Error())
		return
	}
	if asc.AscReqData == nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "ascReqData is mandatory")
		return
	}
	if asc.AscReqData.NotifUri == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "notifUri is mandatory")
		return
	}

	// Authorization: accept the media components as requested; the
	// temporal-validity outcome is "not provided" (no TP restriction).
	// Media subcomponents carrying flow descriptions are folded into
	// dynamic PCC rules at re-derivation (pccrules.go).
	servAuth := pa.ServAuthInfo("NOT_PROVIDED")
	asc.AscRespData = &pa.AppSessionContextRespData{ServAuthInfo: &servAuth}

	id := uuid.NewString()
	sess := AppSession{Context: asc, Created: time.Now().UTC()}
	rec, err := json.Marshal(sess)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode app-session: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storageAppSessions, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist app-session: "+err.Error())
		return
	}

	medComps := 0
	if asc.AscReqData.MedComponents != nil {
		medComps = len(*asc.AscReqData.MedComponents)
	}
	h.logger.Info("pcf: app-session context created",
		"appSessionId", id, "afAppId", deref(asc.AscReqData.AfAppId), "medComponents", medComps)

	// Index the app session under its SUPI so PCC-rule derivation can
	// enumerate the UE's app sessions (pccrules.go). Must precede the
	// re-evaluation trigger — the trigger's re-derivation reads it.
	if asc.AscReqData.Supi != nil {
		h.indexAppSession(r.Context(), string(*asc.AscReqData.Supi), id)
	}

	// N5 trigger: re-evaluate the session-bound SM Policy Association
	// and UpdateNotify the SMF if the decision changed (updatenotify.go).
	h.triggerReevaluation(r, asc.AscReqData)

	w.Header().Set("Content-Type", "application/json")
	// Location per TS 29.514 §4.2.2.2 — the Individual App Session URI.
	w.Header().Set("Location",
		fmt.Sprintf("%s/npcf-policyauthorization/v1/app-sessions/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(asc); err != nil {
		h.logger.Error("pcf: encode app-session context", "err", err)
	}
}

// DeleteAppSession implements TS 29.514 §4.2.4 — Individual Application
// Session Context deletion.
func (h *Handlers) DeleteAppSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "appSessionId")
	if id == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "appSessionId is mandatory")
		return
	}
	recData, err := h.st.GetRecord(r.Context(), realm, storageAppSessions, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown appSessionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read app-session: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storageAppSessions, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete app-session: "+err.Error())
		return
	}
	h.logger.Info("pcf: app-session context deleted", "appSessionId", id)

	// N5 trigger: the AF flow is gone — prune the app-session index
	// FIRST (so re-derivation no longer sees this session's media
	// flows: its PCC rules drop out and the SMF is told to remove the
	// QoS flows via NULL map entries), then re-evaluate the bound SM
	// Policy Association (updatenotify.go).
	var sess AppSession
	if err := json.Unmarshal(recData.Body, &sess); err == nil {
		if sess.Context.AscReqData != nil && sess.Context.AscReqData.Supi != nil {
			h.unindexAppSession(r.Context(), string(*sess.Context.AscReqData.Supi), id)
		}
		h.triggerReevaluation(r, sess.Context.AscReqData)
	}

	w.WriteHeader(http.StatusNoContent)
}

// loadAppSession reads an app-session context from UDSF (any replica).
// ok=false when the record is absent or undecodable — the caller treats
// it as a stale reference.
func (h *Handlers) loadAppSession(ctx context.Context, appSessionID string) (AppSession, bool) {
	rec, err := h.st.GetRecord(ctx, realm, storageAppSessions, appSessionID)
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("pcf: read app-session", "appSessionId", appSessionID, "err", err)
		}
		return AppSession{}, false
	}
	var sess AppSession
	if err := json.Unmarshal(rec.Body, &sess); err != nil {
		h.logger.Warn("pcf: decode app-session", "appSessionId", appSessionID, "err", err)
		return AppSession{}, false
	}
	return sess, true
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
