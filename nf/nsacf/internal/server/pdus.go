// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pdus.go — Nnsacf_NSAC NumOfPDUsUpdate (TS 29.536 §5.2.2.3), the
// SMF-facing PDU-session admission counterpart of NumOfUEsUpdate.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnsacf_nsac"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// pduAdmission is the UDSF-persisted set of PDU sessions admitted to a
// slice, keyed by "<supi>#<pduSessionId>" so INCREASE is idempotent
// per session and DECREASE removes exactly that session. The count is
// the set size (TS 23.501 §5.15.11 — distinct PDU sessions per slice).
type pduAdmission struct {
	PDUs map[string]bool `json:"pdus"`
}

func (a *pduAdmission) count() int { return len(a.PDUs) }

// NumOfPDUsUpdate implements TS 29.536 §5.2.2.3 — increase/decrease the
// per-slice PDU-session count, enforcing the maximum.
func (h *Handlers) NumOfPDUsUpdate(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var req gen.PduACRequestData
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "PduACRequestData decode: "+err.Error())
		return
	}
	if len(req.PduACRequestInfo) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "pduACRequestInfo is mandatory")
		return
	}

	failures := map[string][]gen.AcuFailureItem{}
	for _, info := range req.PduACRequestInfo {
		supi := string(info.Supi)
		sessionKey := supi + "#" + strconv.Itoa(info.PduSessionId)
		for _, op := range info.AcuOperationList {
			admitted, err := h.applyPDUOp(r.Context(), sessionKey, op)
			if err != nil {
				h.writeProblem(w, http.StatusInternalServerError, causeInternal, "pdu admission update: "+err.Error())
				return
			}
			if !admitted {
				failures[supi] = append(failures[supi], gen.AcuFailureItem{
					Snssai:       op.Snssai,
					FailureCause: strPtr(failureMaxPDUs),
				})
			}
		}
	}

	resp := gen.PduACResponseData{}
	if len(failures) > 0 {
		resp.AcuFailureList = &failures
	}
	h.logger.Info("nsacf: NumOfPDUsUpdate processed",
		"pduInfos", len(req.PduACRequestInfo), "rejectedSupis", len(failures))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// applyPDUOp applies one admission operation for a specific PDU
// session. Returns admitted=false only when an INCREASE is rejected
// because the slice is at its PDU-session ceiling.
func (h *Handlers) applyPDUOp(ctx context.Context, sessionKey string, op gen.AcuOperationItem) (admitted bool, err error) {
	key := snssaiKey(op.Snssai)
	adm, err := h.loadPDU(ctx, key)
	if err != nil {
		return false, err
	}
	switch op.UpdateFlag {
	case gen.AcuFlag("INCREASE"):
		if adm.PDUs[sessionKey] {
			return true, nil // already admitted — idempotent
		}
		if adm.count() >= h.maxPDUs {
			h.logger.Info("nsacf: slice at PDU capacity, session rejected",
				"snssai", key, "count", adm.count(), "max", h.maxPDUs, "session", sessionKey)
			return false, nil
		}
		adm.PDUs[sessionKey] = true
	case gen.AcuFlag("DECREASE"):
		if !adm.PDUs[sessionKey] {
			return true, nil // not admitted — nothing to remove
		}
		delete(adm.PDUs, sessionKey)
	case gen.AcuFlag("UPDATE"):
		return true, nil // access-type change only — no count impact
	default:
		return true, nil
	}
	if err := h.storePDU(ctx, key, adm); err != nil {
		return false, err
	}
	return true, nil
}

func (h *Handlers) loadPDU(ctx context.Context, key string) (*pduAdmission, error) {
	rec, err := h.st.GetRecord(ctx, realm, storagePDUs, key)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return &pduAdmission{PDUs: map[string]bool{}}, nil
		}
		return nil, err
	}
	var a pduAdmission
	if err := json.Unmarshal(rec.Body, &a); err != nil {
		return nil, fmt.Errorf("decode pdu admission set: %w", err)
	}
	if a.PDUs == nil {
		a.PDUs = map[string]bool{}
	}
	return &a, nil
}

func (h *Handlers) storePDU(ctx context.Context, key string, adm *pduAdmission) error {
	raw, err := json.Marshal(adm)
	if err != nil {
		return err
	}
	return h.st.PutRecord(ctx, realm, storagePDUs, key, state.Record{
		Body:        raw,
		ContentType: "application/json",
	})
}
