// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the NSACF's Nnsacf_NSAC handlers
// (TS 29.536 §5.2.2.2 NumOfUEsUpdate, §5.2.2.3 NumOfPDUsUpdate).
//
// The per-S-NSSAI registered-UE and PDU-session counters live in UDSF
// (realm=nsacf) so every replica enforces the same admission ceiling —
// after a pod dies, a peer reads the same count and cannot admit past
// the maximum. UE admission dedups by SUPI (distinct-UE count, TS
// 23.501 §5.15.11); PDU admission dedups by (SUPI, PDU-session-ID).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnsacf_nsac"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeInternal = "INTERNAL_ERROR"
)

// failureMaxUEs / failureMaxPDUs are the AcuFailureItem causes when a
// slice is at its registered-UE / PDU-session ceiling. The PDU value
// is the TS 29.536 §6.1.6.3.5 AcuFailureReason enum EXCEED_MAX_PDU_NUM
// (access-type-agnostic); the UE value predates that alignment.
const (
	failureMaxUEs  = "MAX_NBR_UE_REACHED"
	failureMaxPDUs = "EXCEED_MAX_PDU_NUM"
)

// UDSF realm/storage for per-slice admission counters.
const (
	realm       = "nsacf"
	storage     = "slice-counters"
	storagePDUs = "slice-pdu-counters"
)

// StateClient is the narrow platform/state surface the NSACF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// sliceAdmission is the UDSF-persisted set of UEs admitted to a slice.
// The NSACF counts *distinct* registered UEs (TS 23.501 §5.15.11), so
// the admitted SUPIs are tracked as a set — an INCREASE for an
// already-admitted UE is idempotent (no double-count) and a DECREASE
// removes that specific UE. The admission count is the set size.
type sliceAdmission struct {
	UEs map[string]bool `json:"ues"`
}

func (a *sliceAdmission) count() int { return len(a.UEs) }

// Handlers implements the Nnsacf_NSAC endpoints.
type Handlers struct {
	st      StateClient
	maxUEs  int
	maxPDUs int
	logger  *slog.Logger
}

// New constructs a Handlers. maxUEs / maxPDUs are the per-slice
// registered-UE and PDU-session ceilings enforced on INCREASE.
func New(st StateClient, maxUEs, maxPDUs int, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	if maxUEs <= 0 {
		maxUEs = 32
	}
	if maxPDUs <= 0 {
		maxPDUs = 64
	}
	return &Handlers{st: st, maxUEs: maxUEs, maxPDUs: maxPDUs, logger: logger}
}

// Router mounts the Nnsacf_NSAC paths; the app mounts it under
// /nnsacf-nsac/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/slices/ues", h.NumOfUEsUpdate)
	r.Post("/slices/pdus", h.NumOfPDUsUpdate)
	return r
}

// NumOfUEsUpdate implements TS 29.536 §5.2.2.2 — increase/decrease the
// per-slice registered-UE count, enforcing the maximum.
func (h *Handlers) NumOfUEsUpdate(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var req gen.UeACRequestData
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "UeACRequestData decode: "+err.Error())
		return
	}
	if len(req.UeACRequestInfo) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "ueACRequestInfo is mandatory")
		return
	}

	failures := map[string][]gen.AcuFailureItem{}
	for _, info := range req.UeACRequestInfo {
		supi := string(info.Supi)
		for _, op := range info.AcuOperationList {
			admitted, err := h.applyOp(r.Context(), supi, op)
			if err != nil {
				h.writeProblem(w, http.StatusInternalServerError, causeInternal, "admission update: "+err.Error())
				return
			}
			if !admitted {
				failures[supi] = append(failures[supi], gen.AcuFailureItem{
					Snssai:       op.Snssai,
					FailureCause: strPtr(failureMaxUEs),
				})
			}
		}
	}

	resp := gen.UeACResponseData{}
	if len(failures) > 0 {
		resp.AcuFailureList = &failures
	}
	h.logger.Info("nsacf: NumOfUEsUpdate processed",
		"ueInfos", len(req.UeACRequestInfo), "rejectedSupis", len(failures))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// applyOp applies one admission operation for a specific UE. Returns
// admitted=false only when an INCREASE is rejected because the slice is
// at its distinct-UE ceiling. INCREASE is idempotent for an already-
// admitted UE; DECREASE removes that UE.
func (h *Handlers) applyOp(ctx context.Context, supi string, op gen.AcuOperationItem) (admitted bool, err error) {
	key := snssaiKey(op.Snssai)
	adm, err := h.load(ctx, key)
	if err != nil {
		return false, err
	}
	switch op.UpdateFlag {
	case gen.AcuFlag("INCREASE"):
		if adm.UEs[supi] {
			return true, nil // already admitted — idempotent, no double-count
		}
		if adm.count() >= h.maxUEs {
			h.logger.Info("nsacf: slice at capacity, UE rejected",
				"snssai", key, "count", adm.count(), "max", h.maxUEs, "supi", supi)
			return false, nil
		}
		adm.UEs[supi] = true
	case gen.AcuFlag("DECREASE"):
		if !adm.UEs[supi] {
			return true, nil // not admitted — nothing to remove
		}
		delete(adm.UEs, supi)
	case gen.AcuFlag("UPDATE"):
		// Access-type change only — no admission-count impact.
		return true, nil
	default:
		return true, nil
	}
	if err := h.store(ctx, key, adm); err != nil {
		return false, err
	}
	return true, nil
}

func (h *Handlers) load(ctx context.Context, key string) (*sliceAdmission, error) {
	rec, err := h.st.GetRecord(ctx, realm, storage, key)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &sliceAdmission{UEs: map[string]bool{}}, nil
		}
		return nil, err
	}
	var a sliceAdmission
	if err := json.Unmarshal(rec.Body, &a); err != nil {
		return nil, fmt.Errorf("decode admission set: %w", err)
	}
	if a.UEs == nil {
		a.UEs = map[string]bool{}
	}
	return &a, nil
}

func (h *Handlers) store(ctx context.Context, key string, adm *sliceAdmission) error {
	raw, err := json.Marshal(adm)
	if err != nil {
		return err
	}
	return h.st.PutRecord(ctx, realm, storage, key, state.Record{
		Body:        raw,
		ContentType: "application/json",
	})
}

// snssaiKey renders an S-NSSAI as a stable UDSF record key.
func snssaiKey(sn common.Snssai) string {
	if sn.Sd != nil && *sn.Sd != "" {
		return strconv.Itoa(sn.Sst) + "-" + *sn.Sd
	}
	return strconv.Itoa(sn.Sst)
}

func strPtr(s string) *string { return &s }

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
