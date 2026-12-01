// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file implements the PCF's Npcf_UEPolicyControl handlers
// (TS 29.525 §4.2.2.2 Create, §4.2.3.2 Update, §4.2.5 Delete) — the
// AMF-facing UE policy (URSP) association through which the PCF
// delivers UE Route Selection Policy. Associations are persisted to
// UDSF (realm=pcf, storage=ue-policies) so any replica serves the
// Update/Delete.
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	up "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_uepolicycontrol"
	pcfclient "github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/uepolicy"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

type uePolicyDataClient interface {
	GetUePolicySet(ctx context.Context, supi string) (*pcfclient.UePolicySet, error)
}

// UDSF storage bucket for UE policy associations (realm=pcf).
const storageUEPolicies = "ue-policies"

// UEPolicyAssociation is the UDSF-persisted UE policy association.
type UEPolicyAssociation struct {
	Assoc   up.PolicyAssociation `json:"assoc"`
	Created time.Time            `json:"created"`
}

// UEPolicyRouter mounts the Npcf_UEPolicyControl paths; the app mounts
// it under /npcf-ue-policy-control/v1.
func UEPolicyRouter(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/policies", h.CreateUEPolicyAssociation)
	r.Post("/policies/{polAssoId}/update", h.UpdateUEPolicyAssociation)
	r.Delete("/policies/{polAssoId}", h.DeleteUEPolicyAssociation)
	return r
}

// CreateUEPolicyAssociation implements TS 29.525 §4.2.2.2 — establish a
// UE policy association and deliver the URSP.
func (h *Handlers) CreateUEPolicyAssociation(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var req up.PolicyAssociationRequest
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "PolicyAssociationRequest decode: "+err.Error())
		return
	}
	if req.NotificationUri == "" || req.Supi == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "notificationUri and supi are mandatory")
		return
	}

	container, summary, err := h.provisionedUEPolicy(r.Context(), string(req.Supi))
	if err != nil {
		h.writeProblem(w, http.StatusServiceUnavailable, causeInternal,
			"derive provisioned UE policy: "+err.Error())
		return
	}
	id := uuid.NewString()
	assoc := up.PolicyAssociation{Request: &req, Ursp: summary}
	if err := h.putUEPolicy(r.Context(), id, assoc); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist UE policy: "+err.Error())
		return
	}

	// Deliver the provisioned UE policy to the UE (TS 23.502 §4.2.4.3):
	// a MANAGE UE POLICY COMMAND (TS 24.501 §D.5.1) carrying only UDR
	// UePolicySet sections,
	// push it via the AMF's N1N2MessageTransfer (N1 class UPDP).
	// Best-effort — a delivery failure does not fail the association
	// (the AMF pages an idle UE and the PCF can re-deliver on Update).
	if h.amf != nil {
		if err := h.amf.DeliverUEPolicy(r.Context(), string(req.Supi), container); err != nil {
			h.logger.Warn("pcf: URSP delivery via AMF failed", "polAssoId", id, "supi", string(req.Supi), "err", err)
		} else {
			h.logger.Info("pcf: URSP delivered to UE", "polAssoId", id, "supi", string(req.Supi), "bytes", len(container))
		}
	}
	h.logger.Info("pcf: UE policy association created", "polAssoId", id, "supi", string(req.Supi))

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", fmt.Sprintf("%s/npcf-ue-policy-control/v1/policies/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(assoc)
}

// UpdateUEPolicyAssociation implements TS 29.525 §4.2.3.2 — re-evaluate
// and return updated UE policies.
func (h *Handlers) UpdateUEPolicyAssociation(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "polAssoId")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var upd up.PolicyAssociationUpdateRequest
	if err := json.Unmarshal(body, &upd); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "PolicyAssociationUpdateRequest decode: "+err.Error())
		return
	}

	assoc, err := h.getUEPolicy(r.Context(), id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown polAssoId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read UE policy: "+err.Error())
		return
	}
	// Re-read the provisioned sections; the PCF never recreates the previous
	// policy from a built-in DNN, PLMN or slice.
	supi := ""
	if assoc.Request != nil {
		supi = string(assoc.Request.Supi)
	}
	container, summary, err := h.provisionedUEPolicy(r.Context(), supi)
	if err != nil {
		h.writeProblem(w, http.StatusServiceUnavailable, causeInternal,
			"derive provisioned UE policy: "+err.Error())
		return
	}
	assoc.Ursp = summary
	if err := h.putUEPolicy(r.Context(), id, assoc); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist UE policy: "+err.Error())
		return
	}
	nTriggers := 0
	if upd.Triggers != nil {
		nTriggers = len(*upd.Triggers)
	}
	h.logger.Info("pcf: UE policy association updated", "polAssoId", id, "triggers", nTriggers)
	if h.amf != nil {
		if err := h.amf.DeliverUEPolicy(r.Context(), supi, container); err != nil {
			h.logger.Warn("pcf: updated UE policy delivery via AMF failed",
				"polAssoId", id, "supi", supi, "err", err)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(assoc)
}

// DeleteUEPolicyAssociation implements TS 29.525 §4.2.5.
func (h *Handlers) DeleteUEPolicyAssociation(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "polAssoId")
	if _, err := h.getUEPolicy(r.Context(), id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown polAssoId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read UE policy: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storageUEPolicies, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete UE policy: "+err.Error())
		return
	}
	h.logger.Info("pcf: UE policy association deleted", "polAssoId", id)
	w.WriteHeader(http.StatusNoContent)
}

// --- helpers ---

func (h *Handlers) putUEPolicy(ctx context.Context, id string, assoc up.PolicyAssociation) error {
	raw, err := json.Marshal(UEPolicyAssociation{Assoc: assoc, Created: time.Now().UTC()})
	if err != nil {
		return err
	}
	return h.st.PutRecord(ctx, realm, storageUEPolicies, id, state.Record{
		Body:        raw,
		ContentType: "application/json",
	})
}

func (h *Handlers) getUEPolicy(ctx context.Context, id string) (up.PolicyAssociation, error) {
	rec, err := h.st.GetRecord(ctx, realm, storageUEPolicies, id)
	if err != nil {
		return up.PolicyAssociation{}, err
	}
	var stored UEPolicyAssociation
	if err := json.Unmarshal(rec.Body, &stored); err != nil {
		return up.PolicyAssociation{}, fmt.Errorf("decode UE policy: %w", err)
	}
	return stored.Assoc, nil
}

func (h *Handlers) provisionedUEPolicy(ctx context.Context, supi string) ([]byte, *string, error) {
	provider, ok := h.udr.(uePolicyDataClient)
	if !ok || provider == nil {
		return nil, nil, errors.New("UDR UE Policy Set client is not configured")
	}
	data, err := provider.GetUePolicySet(ctx, supi)
	if err != nil {
		return nil, nil, err
	}
	if data == nil || len(data.UePolicySections) == 0 {
		return nil, nil, errors.New("subscriber has no provisioned UE policy sections")
	}
	keys := make([]string, 0, len(data.UePolicySections))
	for key := range data.UePolicySections {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	sections := make([]uepolicy.ProvisionedSection, 0, len(keys))
	for _, key := range keys {
		section := data.UePolicySections[key]
		sections = append(sections, uepolicy.ProvisionedSection{
			UPSI: section.UPSI, Contents: section.UePolicySectionInfo,
		})
	}
	container, err := uepolicy.EncodeManageUEPolicyCommandFromSections(1, sections)
	if err != nil {
		return nil, nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(container)
	return container, &encoded, nil
}
