// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// mt.go — MT (mobile-terminated) SMS delivery (TS 23.540 §5.1): an
// SMS-GMSC / IP-SM-GW hands the SMSF a short message for a UE; the
// SMSF encodes the NAS-SMS downlink stack (SMS-DELIVER → RP-DATA →
// CP-DATA) and pushes it to the UE via the AMF's N1N2MessageTransfer.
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

	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/nassms"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/smtx"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// AMFDeliverer pushes a downlink NAS-SMS payload to a UE via the
// serving AMF (Namf_Communication N1N2MessageTransfer, TS 29.518
// §5.2.2.3.1). Implemented by nf/smsf/internal/namf.Client. Nil ⇒ MT
// delivery is unavailable (the SMSF stores the message but cannot
// push it).
type AMFDeliverer interface {
	DeliverSMS(ctx context.Context, supi string, n1 []byte) error
}

// WithAMF wires the downlink deliverer. Returns the receiver for
// chaining.
func (h *Handlers) WithAMF(amf AMFDeliverer) *Handlers {
	h.amf = amf
	return h
}

// WithTransactions wires the SM-transaction supervisor (network-side
// SMC-5G / SMR of TS 24.011: TC1* and TR1N via the etcd scheduler).
// Nil ⇒ timers disabled — CP-DATA sends are fire-and-forget, exactly
// the pre-supervision behaviour. Returns the receiver for chaining.
func (h *Handlers) WithTransactions(tx *smtx.Dispatcher) *Handlers {
	h.tx = tx
	return h
}

// WithCharging wires Nchf_ConvergedCharging SMS event charging
// (TS 32.291): MO events are charged on acceptance of the RP-DATA, MT
// events on the UE's RP-ACK confirming delivery. Nil ⇒ no charging —
// the pre-charging behaviour. Returns the receiver for chaining.
func (h *Handlers) WithCharging(chf CHFCharger) *Handlers {
	h.chf = chf
	return h
}

// MTRequest is the SMS-GMSC/IP-SM-GW-facing MT delivery request.
type MTRequest struct {
	// ScAddress is the service-centre address placed in RP-OA and used
	// as the message source at the RP layer (TS 24.011 §8.2.5.1).
	ScAddress string `json:"scAddress"`
	// OriginMsisdn is the sender placed in the SMS-DELIVER TP-OA
	// (TS 23.040 §9.2.3.7).
	OriginMsisdn string `json:"originMsisdn"`
	// Text is the message body; GSM-7 or UCS2 is chosen automatically.
	Text string `json:"text"`
	// ScTimestamp is the 7-octet TP-SCTS (TS 23.040 §9.2.3.11).
	// Optional; zero when omitted.
	ScTimestamp []byte `json:"scTimestamp,omitempty"`
}

// MTResponse reports the delivery outcome.
type MTResponse struct {
	Delivered bool   `json:"delivered"`
	Detail    string `json:"detail,omitempty"`
	// Segments is the number of concatenated parts the text was split
	// into (TS 23.040 §9.2.3.24.1); omitted for a single-part
	// delivery (whose response JSON stays byte-identical).
	Segments int `json:"segments,omitempty"`
}

// DeliverMT implements the MT delivery endpoint (TS 23.540 §5.1). The
// UE must have an active SMS context. The SMSF encodes the downlink
// NAS-SMS stack and delivers it via the AMF; delivery failure returns
// 502 so the SMS-GMSC can retry.
func (h *Handlers) DeliverMT(w http.ResponseWriter, r *http.Request) {
	supi := chi.URLParam(r, "supi")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var req MTRequest
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "MTRequest decode: "+err.Error())
		return
	}
	if req.Text == "" || req.OriginMsisdn == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "text and originMsisdn are mandatory")
		return
	}
	if _, err := h.st.GetRecord(r.Context(), realm, storage, supi); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no active SMS context for "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read UE context: "+err.Error())
		return
	}
	if h.amf == nil {
		h.writeProblem(w, http.StatusServiceUnavailable, causeInternal,
			"MT delivery unavailable: no AMF deliverer configured")
		return
	}

	var scts [7]byte
	copy(scts[:], req.ScTimestamp)
	scAddr := req.ScAddress
	if scAddr == "" {
		scAddr = req.OriginMsisdn
	}
	// TI + RP reference are fixed (one outstanding MT transaction per
	// SUPI); the supervision record persists both so the UE's CP-ACK /
	// RP-ACK correlate across replicas. A payload exceeding one TPDU
	// is split into UDH-tagged segments (TS 23.040 §9.2.3.24.1) — N
	// independent short messages with incrementing RP references; the
	// concat reference is drawn per message so parallel MTs to the
	// same UE remain distinguishable.
	segments, err := nassms.EncodeMTDeliverSegments(mtTI, mtRPReference, scAddr, req.OriginMsisdn, req.Text, scts,
		byte(time.Now().UnixNano()))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}

	// Arm supervision BEFORE the send — TS 24.011 §5.3.2.2 sets TC1*
	// when forwarding the CP-DATA (SMC-5G → Wait for CP-ACK) and
	// TS 24.011 §6.2.2.2 sets TR1N (SMR → Wait for RP-ACK). Persisting
	// first means a pod death mid-send still leaves a supervised
	// transaction (worst case: one spurious retransmission). For a
	// concatenated delivery the queued segments persist in the same
	// record: each is sent only after the previous segment's RP-ACK
	// (see uplinkRPReply), and a pod death resumes the sequence on any
	// replica.
	if h.tx != nil {
		if err := h.tx.StartMTSegments(r.Context(), supi, mtTI, mtRPReference, segments); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "arm SM supervision: "+err.Error())
			return
		}
		if err := h.amf.DeliverSMS(r.Context(), supi, segments[0]); err != nil {
			// Lower-layer abort (TS 24.011 §5.3.4) — tear down the
			// just-armed supervision (queued segments drop with it).
			if aerr := h.tx.Abort(r.Context(), smtx.DirectionMT, supi); aerr != nil {
				h.logger.Warn("smsf: MT supervision teardown failed", "supi", supi, "err", aerr)
			}
			h.logger.Warn("smsf: MT delivery via AMF failed", "supi", supi, "err", err)
			h.writeProblem(w, http.StatusBadGateway, causeInternal, "AMF delivery failed: "+err.Error())
			return
		}
	} else {
		// No supervision wired — fire-and-forget, the pre-supervision
		// posture. Segments still go out strictly in order; a failed
		// send aborts the remainder (a partial tail could never be
		// reassembled by the UE anyway).
		for i, seg := range segments {
			if err := h.amf.DeliverSMS(r.Context(), supi, seg); err != nil {
				h.logger.Warn("smsf: MT delivery via AMF failed", "supi", supi,
					"segment", i+1, "segments", len(segments), "err", err)
				h.writeProblem(w, http.StatusBadGateway, causeInternal,
					fmt.Sprintf("AMF delivery failed at segment %d/%d (remainder aborted): %v", i+1, len(segments), err))
				return
			}
		}
	}
	h.logger.Info("smsf: MT SMS delivered", "supi", supi, "origin", req.OriginMsisdn, "chars", len([]rune(req.Text)))

	resp := MTResponse{Delivered: true}
	if len(segments) > 1 {
		resp.Segments = len(segments)
		if h.tx != nil {
			resp.Detail = "concatenated delivery: first segment sent, remainder supervised sequentially"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// mtRPReference is the fixed starting RP-reference for MT delivery in
// this slice; when supervision is wired it is persisted in the
// transaction record and the UE's RP-ACK is correlated against it
// (TS 24.011 §6.3.1). A concatenated delivery increments it per
// segment (each segment is its own RP transaction). A production SMSF
// allocates a fresh reference per RP transaction. mtTI is the CP
// transaction identifier the SMSF (as transaction originator)
// allocates — TS 24.011 §8.1.2.
const (
	mtRPReference = 0x01
	mtTI          = 0x00
)
