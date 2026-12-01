// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package namfcomm implements the AMF's Namf_Communication SBI
// surface — the N1N2MessageTransfer receiver (TS 29.518 §5.2.2.3.1)
// the SMF calls to push N1 (5GSM NAS) and N2 (PDU Session Resource
// Setup or Modify, routed by ngapIeType) toward a UE. The AMF
// resolves the UE's live gNB association and forwards the payloads
// over NGAP.
package namfcomm

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Deliverer pushes an SMF-initiated N1/N2 to a UE's gNB (implemented
// by *ngap.Server). Returns ngap.ErrNoUEConn when the UE has no live
// association on this pod.
type Deliverer interface {
	DeliverN1N2(m ngap.N1N2) error
}

// Pager initiates NGAP Paging for an idle UE (implemented by
// *ngap.Server). Returns the number of gNBs paged.
type Pager interface {
	PageIdleUE(ctx context.Context, gnbGlobalIDHex string, fiveGTMSI []byte) (int, error)
}

// PagingTracker arms the T3513 paging-retransmit supervision on the
// UE's 5GMM context after a Paging was transmitted (TS 24.501
// §5.6.2.2.1). Implemented by *gmm.Dispatcher.
type PagingTracker interface {
	DispatchPagingStarted(ctx context.Context, amfUeNgapID int64) error
}

// n2TransferRecorder persists the establishment-time N2 setup transfer
// on the UE context so a later N2 handover can replay it as the
// Handover Request Transfer (TS 38.413 §9.2.3.4). Implemented by
// *gmm.Dispatcher; detected by type assertion on the PagingTracker so
// existing callers/fakes stay source-compatible.
type n2TransferRecorder interface {
	DispatchN2TransferRecorded(ctx context.Context, amfUeNgapID int64, pduSessionID int, sst uint8, sd, transfer []byte) error
}

// n1SecurityProtector owns NAS security and the persistent downlink NAS
// COUNT. The Namf_Communication boundary receives raw 5GSM from the SMF;
// only GMM may turn it into the protected 5GMM wire PDU sent to the UE.
type n1SecurityProtector interface {
	DispatchSecureN1SM(ctx context.Context, amfUeNgapID int64, pduSessionID uint8, gsmNAS []byte) ([]byte, error)
}

// notificationStarter initiates the TS 24.501 §5.6.3 notification
// procedure (NOTIFICATION + T3565) toward a UE registered over
// non-3GPP access — an N3IWF has no paging channel, so the §5.6.2
// paging path does not apply. Implemented by *gmm.Dispatcher;
// detected by type assertion on the PagingTracker, same convention as
// n2TransferRecorder.
type notificationStarter interface {
	DispatchNotificationStart(ctx context.Context, amfUeNgapID int64) error
}

// Handlers implements the Namf_Communication receiver.
type Handlers struct {
	st      *state.Client
	deliver Deliverer
	pager   Pager
	tracker PagingTracker
	logger  *slog.Logger
}

// New builds the handler. pager may be nil (paging disabled — idle
// UEs get ATTEMPTING_TO_REACH_UE without an NGAP Paging being sent).
// tracker may be nil (T3513 supervision disabled — paging stays
// single-shot).
func New(st *state.Client, deliver Deliverer, pager Pager, tracker PagingTracker, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, deliver: deliver, pager: pager, tracker: tracker, logger: logger}
}

// Router mounts the Namf_Communication paths; the app mounts it under
// /namf-comm/v1.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/ue-contexts/{ueContextId}/n1-n2-messages", h.N1N2MessageTransfer)
	r.Post("/ue-contexts/{ueContextId}/n1-n2-messages/subscriptions", h.N1N2MessageSubscribe)
	r.Delete("/ue-contexts/{ueContextId}/n1-n2-messages/subscriptions/{subscriptionId}", h.N1N2MessageUnSubscribe)
	return r
}

// N1N2MessageTransfer implements TS 29.518 §5.2.2.3.1. It resolves
// the UE by SUPI (ueContextId), extracts the N1 SM message and the
// N2 PDU Session Resource Setup Request Transfer from the multipart
// body, and forwards them to the gNB over NGAP.
func (h *Handlers) N1N2MessageTransfer(w http.ResponseWriter, r *http.Request) {
	supi := chi.URLParam(r, "ueContextId")
	rel, err := sbi.ParseRelated(r.Header.Get("Content-Type"), http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "parse body: "+err.Error())
		return
	}
	var req gen.N1N2MessageTransferReqData
	if err := json.Unmarshal(rel.JSON, &req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "N1N2MessageTransferReqData decode: "+err.Error())
		return
	}

	ctx := r.Context()
	idx, err := gmm.ReadSUPIIndex(ctx, h.st, supi)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "unknown UE "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "resolve UE: "+err.Error())
		return
	}

	msg := ngap.N1N2{
		AMFUENGAPID: idx.AMFUENGAPID,
		RANUENGAPID: idx.RANUENGAPID,
		// Serving-gNB routing hint: lets the NGAP layer forward the
		// PDU to the pod owning the gNB's association when this pod
		// holds no live UE binding (cross-pod N2 forwarding —
		// implementation architecture, see ngap/forward.go).
		GNBGlobalIDHex: idx.GNBGlobalIDHex,
	}
	if req.PduSessionId != nil {
		msg.PDUSessionID = int(*req.PduSessionId)
	}

	// N1: the raw 5GSM NAS message (Establishment Accept).
	if req.N1MessageContainer != nil {
		msg.N1 = rel.Binary[req.N1MessageContainer.N1MessageContent.ContentId]
	}
	// N2: the NGAP transfer IE + its S-NSSAI, routed by ngapIeType
	// (TS 29.518 §6.1.6.3.17): PDU_RES_MOD_REQ carries a PDU Session
	// Resource Modify Request Transfer (TS 38.413 §9.3.4.3) → NGAP
	// PDU Session Resource Modify; anything else keeps the original
	// setup-transfer path (PDU_RES_SETUP_REQ, or absent — legacy
	// senders) → NGAP PDU Session Resource Setup.
	if req.N2InfoContainer != nil && req.N2InfoContainer.SmInfo != nil {
		sm := req.N2InfoContainer.SmInfo
		if sm.N2InfoContent != nil {
			blob := rel.Binary[sm.N2InfoContent.NgapData.ContentId]
			if t := sm.N2InfoContent.NgapIeType; t != nil && *t == gen.PDURESMODREQ {
				msg.N2ModifyTransfer = blob
			} else {
				msg.N2SetupTransfer = blob
			}
		}
		if sm.SNssai != nil {
			msg.SST = byte(sm.SNssai.Sst)
			if sm.SNssai.Sd != nil {
				msg.SD = decodeSD(*sm.SNssai.Sd)
			}
		}
	}
	if len(msg.N2SetupTransfer) > 0 {
		u, err := gmm.LoadUECtx(ctx, h.st, idx.AMFUENGAPID)
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "load UE-AMBR context: "+err.Error())
			return
		}
		msg.UEAggregateMaximumBitRateUL = u.UEAggregateMaximumBitRateUL
		msg.UEAggregateMaximumBitRateDL = u.UEAggregateMaximumBitRateDL
		if msg.UEAggregateMaximumBitRateUL == 0 || msg.UEAggregateMaximumBitRateDL == 0 {
			h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "provisioned UE-AMBR unavailable")
			return
		}
	}

	if len(msg.N1) == 0 && len(msg.N2SetupTransfer) == 0 && len(msg.N2ModifyTransfer) == 0 {
		h.writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "neither N1 nor N2 present")
		return
	}
	if len(msg.N1) > 0 {
		protector, ok := h.tracker.(n1SecurityProtector)
		if !ok {
			h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "GMM N1 security protector unavailable")
			return
		}
		wire, err := protector.DispatchSecureN1SM(ctx, idx.AMFUENGAPID, uint8(msg.PDUSessionID), msg.N1)
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "protect N1 NAS: "+err.Error())
			return
		}
		msg.N1 = wire
	}

	cause := gen.N1N2TRANSFERINITIATED
	if err := h.deliver.DeliverN1N2(msg); err != nil {
		if errors.Is(err, ngap.ErrNoUEConn) {
			// The UE has no live association on this pod (idle, or the
			// pod holding it died). TS 29.518 §5.2.2.3.1: initiate
			// paging and report ATTEMPTING_TO_REACH_UE — the SMF holds
			// the N1/N2 and the UE re-establishes via Service Request.
			cause = gen.ATTEMPTINGTOREACHUE
			h.pageIdleUE(ctx, supi, idx.AMFUENGAPID)
		} else {
			h.writeProblem(w, http.StatusInternalServerError, "INTERNAL_ERROR", "deliver N1N2: "+err.Error())
			return
		}
	} else {
		h.logger.Info("namfcomm: N1N2 delivered to gNB",
			"supi", supi, "pduSessionId", msg.PDUSessionID,
			"n1", len(msg.N1), "n2Setup", len(msg.N2SetupTransfer),
			"n2Modify", len(msg.N2ModifyTransfer))
		// Record the N2 setup transfer on the UE context — an N2
		// handover replays it toward the target gNB (TS 38.413
		// §9.2.3.4). Best-effort: without it, that PDU session just
		// isn't handed over.
		if rec, ok := h.tracker.(n2TransferRecorder); ok && len(msg.N2SetupTransfer) > 0 {
			if err := rec.DispatchN2TransferRecorded(ctx, idx.AMFUENGAPID,
				msg.PDUSessionID, msg.SST, msg.SD, msg.N2SetupTransfer); err != nil {
				h.logger.Warn("namfcomm: record N2 setup transfer failed",
					"supi", supi, "pduSessionId", msg.PDUSessionID, "err", err)
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(gen.N1N2MessageTransferRspData{Cause: cause})
}

// pageIdleUE triggers an NGAP Paging for a UE with no live
// association (TS 38.413 §9.2.5.4). Best-effort: a UE without a
// stored 5G-TMSI (never reached REGISTERED) or origin gNB simply
// isn't paged — the SMF's ATTEMPTING_TO_REACH_UE still lets it retry.
func (h *Handlers) pageIdleUE(ctx context.Context, supi string, amfUeNgapID int64) {
	if h.pager == nil {
		h.logger.Warn("namfcomm: no live association for UE and paging disabled",
			"supi", supi)
		return
	}
	info, err := gmm.LoadUEPagingInfo(ctx, h.st, amfUeNgapID)
	if err != nil {
		h.logger.Warn("namfcomm: cannot load UE paging info", "supi", supi, "err", err)
		return
	}
	if info.NonThreeGPP {
		// The UE's serving node is an N3IWF — no paging channel exists
		// on non-3GPP access. Reachability runs through the
		// notification procedure instead: NOTIFICATION + T3565
		// (TS 24.501 §5.6.3), driven by the gmm dispatcher.
		if starter, ok := h.tracker.(notificationStarter); ok {
			if err := starter.DispatchNotificationStart(ctx, amfUeNgapID); err != nil {
				h.logger.Warn("namfcomm: notification start failed", "supi", supi, "err", err)
				return
			}
			h.logger.Info("namfcomm: non-3GPP UE — NOTIFICATION procedure started", "supi", supi)
		} else {
			h.logger.Warn("namfcomm: non-3GPP UE but no notification dispatcher wired; downlink stays pending",
				"supi", supi)
		}
		return
	}
	if len(info.FiveGTMSI) != 4 || info.GNBGlobalIDHex == "" {
		h.logger.Warn("namfcomm: UE lacks 5G-TMSI / origin gNB; not paging",
			"supi", supi, "state", info.State.String())
		return
	}
	n, err := h.pager.PageIdleUE(ctx, info.GNBGlobalIDHex, info.FiveGTMSI)
	if err != nil {
		h.logger.Warn("namfcomm: paging failed", "supi", supi, "err", err)
		return
	}
	if n > 0 && h.tracker != nil {
		// Arm T3513 so the paging is reinitiated if the UE stays
		// silent (TS 24.501 §5.6.2.2.1). Best-effort: a failed arm
		// leaves the paging single-shot, not undelivered.
		if err := h.tracker.DispatchPagingStarted(ctx, amfUeNgapID); err != nil {
			h.logger.Warn("namfcomm: arm T3513 failed", "supi", supi, "err", err)
		}
	}
	h.logger.Info("namfcomm: idle UE paged", "supi", supi, "gnbs", n)
}

// decodeSD parses a 6-hex-char SD into 3 bytes.
func decodeSD(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 3 {
		return nil
	}
	return b
}

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
