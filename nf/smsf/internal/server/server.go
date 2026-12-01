// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the SMSF's Nsmsf_SMService handlers
// (TS 29.540 §5.2.2.2 Activate, §5.2.2.3 Deactivate, §5.2.2.4
// UplinkSMS).
//
// The UE SM context lives in UDSF (realm=smsf) keyed by SUPI, so any
// replica can serve the Deactivate/UplinkSMS for a context a killed
// peer created. MT-SMS delivery (net→UE, TS 23.540 §5.1) is in mt.go.
// With a UDM wired (WithUDM), Activate/Deactivate also drive the
// Nudm_UECM smsf-3gpp-access registration lifecycle (TS 29.503
// §5.3.2.2.5 / §5.3.2.4.5), best-effort.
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

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmsf_smservice"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/nassms"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/smtx"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// UDSF realm/storage for SMS UE contexts + delivered (relayed) messages.
const (
	realm      = "smsf"
	storage    = "sm-contexts"
	storageSMS = "sms-log"
)

// DeliveredSMS is a relayed uplink short message — the decoded result of
// the NAS-SMS stack (TS 24.011 / TS 23.040). Persisted in UDSF so the
// downlink/routing path (SMS-GMSC/IP-SM-GW) can pick it up on any replica.
type DeliveredSMS struct {
	SmsRecordID string    `json:"smsRecordId"`
	Origin      string    `json:"origin"`      // SUPI of the sending UE
	Destination string    `json:"destination"` // TP-DA MSISDN
	Text        string    `json:"text"`
	At          time.Time `json:"at"`
	// ChargingRef is the Nchf chargingDataRef (= the CHF's CDR key) of
	// the charged MO event. Empty when charging is unwired or failed
	// (best-effort posture).
	ChargingRef string `json:"chargingRef,omitempty"`
	// Segments is the number of concatenated parts (TS 23.040
	// §9.2.3.24.1) reassembled into this record; omitted for a
	// single-part message (whose JSON stays byte-identical).
	Segments int `json:"segments,omitempty"`
	// ChargingRefs are the per-segment chargingDataRefs of a
	// reassembled message — MO charging is per segment (each segment
	// is one SM event); missing entries were best-effort failures.
	ChargingRefs []string `json:"chargingRefs,omitempty"`
}

// StateClient is the narrow platform/state surface the SMSF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// UeContext is the UDSF-persisted SMS UE context.
type UeContext struct {
	Data    gen.UeSmsContextData `json:"data"`
	Created time.Time            `json:"created"`
}

// CHFCharger is the Nchf_ConvergedCharging surface
// (internal/client.CHF). Optional — set via WithCharging; nil disables
// SMS charging.
type CHFCharger interface {
	ChargeSMS(ctx context.Context, supi string, mo bool) (chargingRef string, err error)
}

// UECMRegistrar is the Nudm_UECM surface (internal/client.UDM) the
// activation lifecycle drives. Optional — set via WithUDM; nil skips
// the UDM registration leg (the pre-UECM behaviour).
type UECMRegistrar interface {
	RegisterSMSF(ctx context.Context, supi string) error
	DeregisterSMSF(ctx context.Context, supi string) error
}

// Handlers implements the Nsmsf_SMService endpoints.
type Handlers struct {
	st     StateClient
	amf    AMFDeliverer     // optional MT delivery (net→UE); nil = store-only
	tx     *smtx.Dispatcher // optional TS 24.011 SMC/SMR supervision; nil = timers disabled
	chf    CHFCharger       // optional SMS event charging; nil = no charging
	udm    UECMRegistrar    // optional Nudm_UECM registration; nil = no UDM leg
	logger *slog.Logger
}

// WithUDM wires the Nudm_UECM registrar: Activate then registers the
// SMSF at the UDM (TS 29.503 §5.3.2.2.5), Deactivate deregisters it
// (§5.3.2.4.5). Both legs are best-effort — a UDM outage never blocks
// the SMS activation lifecycle.
func (h *Handlers) WithUDM(u UECMRegistrar) { h.udm = u }

// New constructs a Handlers.
func New(st StateClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{st: st, logger: logger}
}

// Router mounts the Nsmsf_SMService paths; the app mounts it under
// /nsmsf-sms/v2.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Put("/ue-contexts/{supi}", h.Activate)
	r.Delete("/ue-contexts/{supi}", h.Deactivate)
	r.Post("/ue-contexts/{supi}/sendsms", h.UplinkSMS)
	r.Post("/ue-contexts/{supi}/mt-sms", h.DeliverMT)
	return r
}

// Activate implements TS 29.540 §5.2.2.2 — create (201) or update
// (204) the UE Context for SMS.
func (h *Handlers) Activate(w http.ResponseWriter, r *http.Request) {
	supi := chi.URLParam(r, "supi")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var data gen.UeSmsContextData
	if err := json.Unmarshal(body, &data); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "UeSmsContextData decode: "+err.Error())
		return
	}
	if data.AccessType == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "accessType is mandatory")
		return
	}

	// Detect create-vs-update by probing UDSF for the SUPI-keyed record.
	_, gerr := h.st.GetRecord(r.Context(), realm, storage, supi)
	existed := gerr == nil
	if gerr != nil && !errors.Is(gerr, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read UE context: "+gerr.Error())
		return
	}

	rec, err := json.Marshal(UeContext{Data: data, Created: time.Now().UTC()})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode UE context: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, supi, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist UE context: "+err.Error())
		return
	}

	// Nudm_UECM SMSF registration (TS 29.503 §5.3.2.2.5, TS 23.502
	// §4.13.3.1) — the SMSF claims the serving-SMSF role for the UE.
	// Best-effort, same posture as the CHF leg: a UDM failure is
	// logged and the activation stands (the next Activate repeats the
	// idempotent PUT).
	if h.udm != nil {
		if err := h.udm.RegisterSMSF(r.Context(), supi); err != nil {
			h.logger.Warn("smsf: UDM UECM registration failed (continuing)", "supi", supi, "err", err)
		}
	}

	if existed {
		h.logger.Info("smsf: SMS UE context updated", "supi", supi, "accessType", string(data.AccessType))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h.logger.Info("smsf: SMS service activated", "supi", supi, "accessType", string(data.AccessType))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", fmt.Sprintf("%s/nsmsf-sms/v2/ue-contexts/%s", apiRoot(r), supi))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(data)
}

// Deactivate implements TS 29.540 §5.2.2.3 — delete the UE Context.
func (h *Handlers) Deactivate(w http.ResponseWriter, r *http.Request) {
	supi := chi.URLParam(r, "supi")
	if _, err := h.st.GetRecord(r.Context(), realm, storage, supi); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown UE context "+supi)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read UE context: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, supi); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete UE context: "+err.Error())
		return
	}
	// Nudm_UECM SMSF deregistration (TS 29.503 §5.3.2.4.5, TS 23.502
	// §4.13.3.2). Best-effort — the local deactivation already stands;
	// a stale UDM registration is replaced by the next Activate's PUT.
	if h.udm != nil {
		if err := h.udm.DeregisterSMSF(r.Context(), supi); err != nil {
			h.logger.Warn("smsf: UDM UECM deregistration failed (continuing)", "supi", supi, "err", err)
		}
	}
	h.logger.Info("smsf: SMS service deactivated", "supi", supi)
	w.WriteHeader(http.StatusNoContent)
}

// UplinkSMS implements TS 29.540 §5.2.2.4 — accept an uplink SMS record
// for an active UE Context.
func (h *Handlers) UplinkSMS(w http.ResponseWriter, r *http.Request) {
	supi := chi.URLParam(r, "supi")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var rec gen.SmsRecordData
	if err := json.Unmarshal(body, &rec); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "SmsRecordData decode: "+err.Error())
		return
	}
	if rec.SmsRecordId == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "smsRecordId is mandatory")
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

	// If the relay payload is present, decode the NAS-SMS stack
	// (RP-DATA → SMS-SUBMIT → TP-User-Data, TS 24.011 §8.2 / TS 23.040
	// §9.2.2.2) to extract the destination + text, and record the
	// delivered message in UDSF for the MT/routing path.
	if rec.SmsPayload != nil && len(*rec.SmsPayload) > 0 {
		payload := *rec.SmsPayload

		// With supervision wired, the SMSF terminates the CP layer
		// (SMC-5G, TS 24.011 §5.3.2.2) and consumes the RP replies
		// (SMR, TS 24.011 §6.3.1): CP-ACK / CP-ERROR / CP-DATA
		// (RP-ACK/RP-ERROR) drive the persisted transaction FSM.
		rpPDU := payload
		var cpTI byte
		cpWrapped := false
		if h.tx != nil && payload[0]&0x0F == 0x09 { // PD=0x9 "SMS messages" — TS 24.011 §8.1.2
			cp, cerr := nassms.DecodeCP(payload)
			if cerr != nil {
				h.writeProblem(w, http.StatusBadRequest, causeBadParam, "CP decode: "+cerr.Error())
				return
			}
			// TI flag (bit 4 of the TI nibble): set in messages sent
			// TO the transaction originator — a set flag on the UE's
			// message means it answers the network-originated (MT)
			// transaction (TS 24.011 §8.1.2).
			networkOriginated := cp.TI&0x08 != 0
			switch cp.MsgType {
			case nassms.CPAck:
				// TS 24.011 §5.3.2.2 — resets TC1*; SMC-5G leaves
				// Wait for CP-ACK.
				if _, terr := h.tx.OnCPAck(r.Context(), supi, networkOriginated); terr != nil {
					h.logger.Warn("smsf: CP-ACK dispatch failed", "supi", supi, "err", terr)
				}
				w.WriteHeader(http.StatusNoContent)
				return
			case nassms.CPError:
				// TS 24.011 §5.3.4 — abort, timers reset, error report.
				if _, terr := h.tx.OnCPError(r.Context(), supi, networkOriginated, cp.Cause); terr != nil {
					h.logger.Warn("smsf: CP-ERROR dispatch failed", "supi", supi, "err", terr)
				}
				w.WriteHeader(http.StatusNoContent)
				return
			case nassms.CPData:
				cpWrapped, cpTI, rpPDU = true, cp.TI, cp.UserData
			}
		}
		if h.tx != nil {
			if rp, rerr := nassms.DecodeRP(rpPDU); rerr == nil &&
				(rp.MTI == nassms.RPAckMSToNet || rp.MTI == nassms.RPErrorMSToNet) {
				h.uplinkRPReply(w, r, supi, rp, cpWrapped, cpTI)
				return
			}
		}

		up, derr := nassms.DecodeUplinkMessage(rpPDU)
		if derr != nil {
			h.writeProblem(w, http.StatusBadRequest, causeBadParam, "SMS relay decode: "+derr.Error())
			return
		}
		dest, rpRef := up.Dest, up.RPRef
		if up.Concat == nil {
			msg := DeliveredSMS{
				SmsRecordID: rec.SmsRecordId,
				Origin:      supi,
				Destination: dest,
				Text:        up.Text,
				At:          time.Now().UTC(),
			}
			// Charge the MO SMS event on acceptance of the RP-DATA — the
			// point the RP-ACK is generated (TS 24.011 §7.3.2: the RP-ACK
			// acknowledges the MO short message). Best-effort, same posture
			// as the SMF's charging trigger: a charging failure is logged
			// and the relay proceeds uncharged.
			if h.chf != nil {
				if cref, cerr := h.chf.ChargeSMS(r.Context(), supi, true); cerr != nil {
					h.logger.Warn("smsf: MO SMS charging failed (continuing)", "supi", supi, "err", cerr)
				} else {
					msg.ChargingRef = cref
				}
			}
			if raw, merr := json.Marshal(msg); merr == nil {
				_ = h.st.PutRecord(r.Context(), realm, storageSMS, rec.SmsRecordId, state.Record{
					Body:        raw,
					ContentType: "application/json",
				})
			}
		} else {
			// Concatenated segment (TS 23.040 §9.2.3.24.1/§9.2.3.24.8):
			// fold it into the UDSF reassembly record — charged per
			// segment inside, duplicates idempotent. The CP/RP acks
			// below are per segment regardless (each RP-DATA is its
			// own transaction, TS 24.011 §8.2).
			assembled, dup, serr := h.moSegment(r.Context(), supi, rec.SmsRecordId, up)
			if serr != nil {
				// Not acked ⇒ the UE's SM-transport retransmits the
				// segment and a healthy replica retries the store.
				h.writeProblem(w, http.StatusInternalServerError, causeInternal, serr.Error())
				return
			}
			switch {
			case assembled != nil:
				if raw, merr := json.Marshal(assembled); merr == nil {
					_ = h.st.PutRecord(r.Context(), realm, storageSMS, assembled.SmsRecordID, state.Record{
						Body:        raw,
						ContentType: "application/json",
					})
				}
				h.logger.Info("smsf: MO concatenated SMS reassembled",
					"supi", supi, "destination", dest, "ref", up.Concat.Ref,
					"segments", up.Concat.Total, "chars", len(assembled.Text))
			case dup:
				h.logger.Info("smsf: duplicate MO segment ignored (re-acked)",
					"supi", supi, "ref", up.Concat.Ref, "seq", up.Concat.Seq)
			default:
				h.logger.Info("smsf: MO segment stored for reassembly",
					"supi", supi, "ref", up.Concat.Ref,
					"seq", up.Concat.Seq, "total", up.Concat.Total)
			}
		}
		// CP-ACK the received CP-DATA (TS 24.011 §5.3.2.2 — "the RPDU
		// is passed to the SM-RL, the CP-ACK message is sent").
		if cpWrapped && h.amf != nil {
			if err := h.amf.DeliverSMS(r.Context(), supi, nassms.BuildCPAck(cpTI)); err != nil {
				h.logger.Warn("smsf: CP-ACK downlink delivery failed", "supi", supi, "err", err)
			}
		}
		// Acknowledge the MO short message to the UE (TS 24.011
		// §7.3.2): RP-ACK wrapped in CP-DATA, delivered downlink via
		// the AMF. Best-effort — the relay already succeeded. With
		// supervision wired, this CP-DATA(RP-ACK) send is itself
		// TC1*-guarded (TS 24.011 §5.3.2.2, network MO case).
		if h.amf != nil {
			const moAckTI = 0x00
			ack := nassms.EncodeCPData(moAckTI, nassms.BuildRPAck(rpRef))
			if h.tx != nil {
				if terr := h.tx.StartMOAck(r.Context(), supi, moAckTI, rpRef, ack); terr != nil {
					h.logger.Warn("smsf: MO-ack supervision arm failed", "supi", supi, "err", terr)
				}
			}
			if err := h.amf.DeliverSMS(r.Context(), supi, ack); err != nil {
				h.logger.Warn("smsf: RP-ACK downlink delivery failed", "supi", supi, "err", err)
			}
		}
		h.logger.Info("smsf: uplink SMS relayed",
			"supi", supi, "smsRecordId", rec.SmsRecordId, "destination", dest, "chars", len(up.Text))
		w.WriteHeader(http.StatusNoContent)
		return
	}

	h.logger.Info("smsf: uplink SMS accepted", "supi", supi, "smsRecordId", rec.SmsRecordId)
	w.WriteHeader(http.StatusNoContent)
}

// uplinkRPReply consumes the UE's RP-ACK / RP-ERROR answering the MT
// RP-DATA (TS 24.011 §6.3.1 case a): TR1N is reset and the SMR enters
// Idle. If the reply arrived wrapped in a CP-DATA, that CP-DATA is
// acknowledged with a CP-ACK (TS 24.011 §5.3.2.2).
func (h *Handlers) uplinkRPReply(w http.ResponseWriter, r *http.Request, supi string, rp *nassms.RPMessage, cpWrapped bool, cpTI byte) {
	ack := rp.MTI == nassms.RPAckMSToNet
	out, err := h.tx.OnRPReply(r.Context(), supi, ack, rp.Reference, rp.Cause)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "RP reply dispatch: "+err.Error())
		return
	}
	if out != nil && out.SendCPAck && cpWrapped && h.amf != nil {
		// Our CP-ACK answers the UE's CP-DATA on the transaction WE
		// originated → TI flag 0 (TS 24.011 §8.1.2).
		if derr := h.amf.DeliverSMS(r.Context(), supi, nassms.BuildCPAck(cpTI&0x07)); derr != nil {
			h.logger.Warn("smsf: CP-ACK downlink delivery failed", "supi", supi, "err", derr)
		}
	}
	// Charge the MT SMS event only on CONFIRMED delivery — the UE's
	// RP-ACK completing the MT transaction (TS 24.011 §6.3.1 case a,
	// OutcomeComplete with an empty Reason). RP-ERROR carries a Reason,
	// stale replies resolve to OutcomeNone, and TC1*/TR1N exhaustion
	// aborts inside the dispatcher — none of those reach this charge
	// point, so failed deliveries are never charged. Best-effort: a
	// charging failure is logged, the delivery outcome stands.
	if h.chf != nil && ack && out != nil && out.Kind == smtx.OutcomeComplete {
		if _, cerr := h.chf.ChargeSMS(r.Context(), supi, false); cerr != nil {
			h.logger.Warn("smsf: MT SMS charging failed (continuing)", "supi", supi, "err", cerr)
		}
	}
	// A confirmed segment of a concatenated MT delivery releases the
	// next one (TS 23.040 §9.2.3.24.1 — N independent short messages,
	// sent strictly sequentially): the dispatcher already armed the
	// popped segment's TC1*/TR1N, so a failed send here is retried by
	// the retransmission path (TS 24.011 §5.3.2.2).
	if out != nil && out.Kind == smtx.OutcomeComplete && len(out.NextSegment) > 0 && h.amf != nil {
		if derr := h.amf.DeliverSMS(r.Context(), supi, out.NextSegment); derr != nil {
			h.logger.Warn("smsf: next MT segment delivery failed (TC1* retransmits)",
				"supi", supi, "segment", out.SegIndex, "segments", out.SegTotal, "err", derr)
		} else {
			h.logger.Info("smsf: next MT segment delivered",
				"supi", supi, "segment", out.SegIndex, "segments", out.SegTotal)
		}
	}
	h.logger.Info("smsf: MT RP reply consumed", "supi", supi, "rpAck", ack, "ref", rp.Reference)
	w.WriteHeader(http.StatusNoContent)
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
