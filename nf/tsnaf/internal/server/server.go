// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the TSN AF's application-facing bridge API.
// The TSN AF is a specialised Application Function: it fronts a
// TSN/TSC bridge and authorises the bridge's per-port QoS by driving
// Npcf_PolicyAuthorization (TS 29.514) toward the PCF — the same
// mechanism nf/af uses, applied to the time-sensitive-communication
// QoS the TSCTSF describes (Ntsctsf_QoSandTSCAssistance, TS 29.565
// §5.3).
//
// The bridge API here is the TSN AF's own (non-3GPP) application-facing
// surface; the southbound Npcf_PolicyAuthorization exchange it fans
// out to is the standardised part. TSN bridge session records live in
// UDSF (realm=tsnaf) so any replica can tear a bridge down.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	"github.com/makemytechnology/mmt-studio-core/nf/tsnaf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
	causeUpstream = "SYSTEM_FAILURE"
)

// UDSF realm/storage for TSN bridge session records.
const (
	realm   = "tsnaf"
	storage = "bridge-sessions"
)

// PCFClient is the narrow Npcf_PolicyAuthorization surface the TSN AF
// needs.
type PCFClient interface {
	CreateAppSession(ctx context.Context, asc pa.AppSessionContext) (string, error)
	UpdateAppSession(ctx context.Context, appSessionID string, upd pa.AppSessionContextUpdateData) (*pa.AppSessionContext, error)
	DeleteAppSession(ctx context.Context, appSessionID string) error
}

// StateClient is the narrow platform/state surface the TSN AF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// BridgeRequest is the TSN AF's northbound trigger: register a
// TSN/TSC bridge port and authorise its QoS. The bandwidths map onto
// the TSC QoS the TSCTSF assists (TS 29.565 §5.3).
type BridgeRequest struct {
	NotifURI   string `json:"notifUri"`
	BridgeID   string `json:"bridgeId"`
	PortNumber int    `json:"portNumber"`
	Supi       string `json:"supi,omitempty"`
	Dnn        string `json:"dnn,omitempty"`
	MarBwUl    string `json:"marBwUl,omitempty"` // e.g. "10 Mbps"
	MarBwDl    string `json:"marBwDl,omitempty"`
}

// BridgeSession is the UDSF-persisted TSN bridge record: the
// northbound request plus the PCF app-session opened for it.
type BridgeSession struct {
	Req          BridgeRequest `json:"req"`
	PCFAppSessID string        `json:"pcfAppSessionId"`
	Created      time.Time     `json:"created"`
}

// Handlers implements the TSN AF bridge endpoints.
type Handlers struct {
	pcf    PCFClient
	st     StateClient
	logger *slog.Logger
}

// New constructs a Handlers.
func New(pcf PCFClient, st StateClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{pcf: pcf, st: st, logger: logger}
}

// Router mounts the TSN AF bridge API. Mounted by the app under
// /ntsnaf-bridge/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/bridges", h.CreateBridge)
	r.Post("/bridges/{bridgeSessionId}/update", h.UpdateBridge)
	r.Post("/bridges/{bridgeSessionId}/delete", h.DeleteBridge)
	return r
}

// UpdateBridge re-authorises a TSN bridge port's QoS: it loads the
// record (from UDSF — any replica), drives Npcf_PolicyAuthorization
// Update (TS 29.514 §4.2.3, PATCH), and re-persists the record.
func (h *Handlers) UpdateBridge(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "bridgeSessionId")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var br BridgeRequest
	if err := json.Unmarshal(body, &br); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "BridgeRequest decode: "+err.Error())
		return
	}

	recData, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown bridgeSessionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read bridge session: "+err.Error())
		return
	}
	var sess BridgeSession
	if err := json.Unmarshal(recData.Body, &sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode bridge session: "+err.Error())
		return
	}

	upd := updateFromBridge(br)
	if _, err := h.pcf.UpdateAppSession(r.Context(), sess.PCFAppSessID, upd); err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "PCF app-session gone")
			return
		}
		h.writeProblem(w, http.StatusBadGateway, causeUpstream, "PCF app-session update: "+err.Error())
		return
	}

	if br.MarBwUl != "" {
		sess.Req.MarBwUl = br.MarBwUl
	}
	if br.MarBwDl != "" {
		sess.Req.MarBwDl = br.MarBwDl
	}
	rec, err := json.Marshal(sess)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode bridge session: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist bridge session: "+err.Error())
		return
	}
	h.logger.Info("tsnaf: TSN bridge re-authorised", "bridgeSessionId", id, "pcfAppSessionId", sess.PCFAppSessID)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(sess)
}

// updateFromBridge maps a BridgeRequest to the modifiable media
// component of an AppSessionContextUpdateData (TS 29.514 §5.6.2.5).
func updateFromBridge(br BridgeRequest) pa.AppSessionContextUpdateData {
	var upd pa.AppSessionContextUpdateData
	if br.MarBwUl != "" || br.MarBwDl != "" {
		mc := pa.MediaComponent{MedCompN: br.PortNumber}
		mt := pa.MediaType("DATA")
		mc.MedType = &mt
		if br.MarBwUl != "" {
			ul := common.BitRate(br.MarBwUl)
			mc.MarBwUl = &ul
		}
		if br.MarBwDl != "" {
			dl := common.BitRate(br.MarBwDl)
			mc.MarBwDl = &dl
		}
		fs := pa.FlowStatus("ENABLED")
		mc.FStatus = &fs
		upd.MedComponents = &map[string]pa.MediaComponent{"0": mc}
	}
	return upd
}

// CreateBridge authorises a TSN bridge port: it fans out an
// Npcf_PolicyAuthorization Create (TS 29.514 §4.2.2) to the PCF and
// persists the TSN AF-local record.
func (h *Handlers) CreateBridge(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var br BridgeRequest
	if err := json.Unmarshal(body, &br); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "BridgeRequest decode: "+err.Error())
		return
	}
	if br.NotifURI == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "notifUri is mandatory")
		return
	}
	if br.BridgeID == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "bridgeId is mandatory")
		return
	}

	asc := ascFromBridge(br)
	pcfID, err := h.pcf.CreateAppSession(r.Context(), asc)
	if err != nil {
		h.writeProblem(w, http.StatusBadGateway, causeUpstream, "PCF app-session create: "+err.Error())
		return
	}

	id := uuid.NewString()
	sess := BridgeSession{Req: br, PCFAppSessID: pcfID, Created: time.Now().UTC()}
	rec, err := json.Marshal(sess)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode bridge session: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		_ = h.pcf.DeleteAppSession(r.Context(), pcfID)
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist bridge session: "+err.Error())
		return
	}

	h.logger.Info("tsnaf: TSN bridge authorised",
		"bridgeSessionId", id, "bridgeId", br.BridgeID, "port", br.PortNumber, "pcfAppSessionId", pcfID)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", fmt.Sprintf("%s/ntsnaf-bridge/v1/bridges/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(sess)
}

// DeleteBridge tears a bridge down: it loads the record (from UDSF —
// any replica), drives Npcf_PolicyAuthorization Delete (TS 29.514
// §4.2.4), and drops the record.
func (h *Handlers) DeleteBridge(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "bridgeSessionId")
	recData, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown bridgeSessionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read bridge session: "+err.Error())
		return
	}
	var sess BridgeSession
	if err := json.Unmarshal(recData.Body, &sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode bridge session: "+err.Error())
		return
	}

	if err := h.pcf.DeleteAppSession(r.Context(), sess.PCFAppSessID); err != nil {
		h.writeProblem(w, http.StatusBadGateway, causeUpstream, "PCF app-session delete: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete bridge session: "+err.Error())
		return
	}
	h.logger.Info("tsnaf: TSN bridge released", "bridgeSessionId", id, "pcfAppSessionId", sess.PCFAppSessID)
	w.WriteHeader(http.StatusNoContent)
}

// ascFromBridge maps the northbound BridgeRequest to a TS 29.514
// AppSessionContext (§5.6.2.2) — the bridge port's QoS becomes a
// media component the PCF turns into PCC rules.
func ascFromBridge(br BridgeRequest) pa.AppSessionContext {
	afAppID := "tsn-bridge-" + br.BridgeID
	req := &pa.AppSessionContextReqData{
		NotifUri: common.Uri(br.NotifURI),
		AfAppId:  &afAppID,
	}
	if br.Supi != "" {
		s := common.Supi(br.Supi)
		req.Supi = &s
	}
	if br.Dnn != "" {
		req.Dnn = &br.Dnn
	}
	if br.MarBwUl != "" || br.MarBwDl != "" {
		mc := pa.MediaComponent{MedCompN: br.PortNumber}
		mt := pa.MediaType("DATA")
		mc.MedType = &mt
		if br.MarBwUl != "" {
			ul := common.BitRate(br.MarBwUl)
			mc.MarBwUl = &ul
		}
		if br.MarBwDl != "" {
			dl := common.BitRate(br.MarBwDl)
			mc.MarBwDl = &dl
		}
		fs := pa.FlowStatus("ENABLED")
		mc.FStatus = &fs
		req.MedComponents = &map[string]pa.MediaComponent{"0": mc}
	}
	return pa.AppSessionContext{AscReqData: req}
}

func apiRoot(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
