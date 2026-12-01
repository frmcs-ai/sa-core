// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	nasruntime "github.com/makemytechnology/nasgen/pkg/runtime"
)

// procCodeInitialUEMessage identifies the InitialUEMessage elementary
// procedure (TS 38.413 §9.4 Table 9.4-1).
const procCodeInitialUEMessage = 15

// procCodeDownlinkNASTransport identifies the DownlinkNASTransport
// elementary procedure (TS 38.413 §9.4 Table 9.4-1).
const procCodeDownlinkNASTransport = 4

// handleInitialUEMessage processes one inbound NGAP InitialUEMessage
// (TS 38.413 §8.6.3). It:
//
//  1. Extracts RAN_UE_NGAP_ID + NAS-PDU.
//  2. Resolves the gNB association's GlobalGnbIDHex (set on the
//     IncomingConn once NG Setup completed).
//  3. Decodes the inner NAS message. Two initial NAS messages are
//     handled: a plain RegistrationRequest (the original slice-2a
//     path, byte-identical) and an integrity-protected ServiceRequest
//     from a CM-IDLE UE re-establishing the connection — typically in
//     answer to paging (TS 24.501 §5.6.1, TS 38.413 §8.6.1). Anything
//     else is logged and dropped.
//  4. RegistrationRequest: allocates an AMF_UE_NGAP_ID and calls into
//     gmm.Dispatcher.DispatchInitialRegistration which persists the
//     UE record to UDSF and returns the next NAS payload.
//     ServiceRequest: resolves the UE from the 5G-S-TMSI (UDSF TMSI
//     index) and routes into DispatchServiceRequest, binding the NEW
//     RAN-UE-NGAP-ID / association.
//  5. Wraps the answer in a DownlinkNASTransport PDU and sends it
//     back on the same SCTP stream.
//
// NOTE ON LOG LEVEL. The completion lines below are DEBUG, not INFO.
// They are per-procedure: at 500M that is ~3.9M structured lines per
// second, and the cost is not only the sink — slog formats the
// attributes inside the NF, on the procedure path, before anything is
// written. INFO was right at 600 calls/s and wrong by four orders of
// magnitude here; the operational signal belongs to the metrics and
// saturation surfaces, which are aggregates by construction.
func handleInitialUEMessage(
	ctx context.Context,
	disp *gmm.Dispatcher,
	gnbResolver gnbIDResolver,
	conn IncomingConn,
	env *wire.Envelope,
	stream int,
	identity AMFIdentity,
	adm *Admission,
	log *slog.Logger,
) {
	if env.Type != wire.InitiatingMessage {
		log.Warn("ngap: InitialUEMessage not an initiating message",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	var req genngap.InitialUEMessage
	if err := req.UnmarshalAPER(env.Value); err != nil {
		log.Error("ngap: InitialUEMessage decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}

	var (
		ranUeNgapID int64
		nasPDU      []byte
		uli         gmm.ULIParams
	)
	for i := range req.ProtocolIEs {
		ie := &req.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				ranUeNgapID = int64(*ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdNASPDU):
			if ie.Value.NASPDU != nil {
				nasPDU = []byte(*ie.Value.NASPDU)
			}
		case int64(genngap.IdUserLocationInformation):
			// TS 38.413 §9.2.5.1 — User Location Information, decoded
			// per §9.3.1.16 (NR choice only) and persisted on the UECtx.
			uli, _ = parseULINR(ie.Value.UserLocationInformation)
		}
	}
	if ranUeNgapID == 0 {
		log.Warn("ngap: InitialUEMessage missing RAN_UE_NGAP_ID",
			"peer", conn.RemoteAddr())
		return
	}
	if len(nasPDU) == 0 {
		log.Warn("ngap: InitialUEMessage missing NAS-PDU",
			"peer", conn.RemoteAddr())
		return
	}

	gnbID := gnbResolver.GnbGlobalIDHex(conn.RemoteAddr())

	regType, ueNgKSI, miKind, miHex, requestedNssai, ueSecurityCapability, ok, registrationDecodeErr := parseInitialRegistrationRequest(nasPDU)
	if registrationDecodeErr != nil {
		// The codec recognized REGISTRATION REQUEST from its generated
		// message-type constant but rejected its information elements.
		// TS 24.501 §5.5.1.2.8(b) says this is answered, not dropped.
		amfUeNgapID, err := gmm.AllocAMFUENGAPID()
		if err != nil {
			log.Error("ngap: alloc AMF_UE_NGAP_ID for protocol reject failed",
				"peer", conn.RemoteAddr(), "err", err)
			return
		}
		gnbResolver.rememberUEConn(amfUeNgapID, conn, stream)
		cause := registrationRequestProtocolErrorCause(registrationDecodeErr)
		outcome, err := disp.DispatchInitialRegistrationProtocolError(
			ctx, amfUeNgapID, ranUeNgapID, cause, registrationDecodeErr)
		if err != nil {
			log.Error("ngap: persist registration protocol reject failed",
				"peer", conn.RemoteAddr(), "amfUeNgapId", amfUeNgapID,
				"ranUeNgapId", ranUeNgapID, "err", err)
			return
		}
		if sendInitialNASOutcome(conn, stream, outcome, log) {
			log.Debug("ngap: malformed Registration Request rejected",
				"peer", conn.RemoteAddr(), "gnb", gnbID,
				"amfUeNgapId", amfUeNgapID, "ranUeNgapId", ranUeNgapID,
				"cause5gmm", cause)
		}
		return
	}
	if !ok {
		// Not a plain Registration Request — a CM-IDLE UE answering a
		// page delivers its SERVICE REQUEST in the InitialUEMessage
		// instead (TS 24.501 §5.6.1.2, TS 38.413 §8.6.1).
		if tmsiHex, srOK := peekInitialServiceRequest(nasPDU); srOK {
			handleInitialServiceRequest(ctx, disp, gnbResolver, conn, stream, ranUeNgapID, tmsiHex, nasPDU, uli, log)
			return
		}
		log.Warn("ngap: InitialUEMessage NAS-PDU is neither a Registration Request nor a Service Request — dropping",
			"peer", conn.RemoteAddr(), "gnb", gnbID)
		return
	}

	// NAS Reroute / AMF Reallocation (TS 38.413 §8.6.3). Decided BEFORE
	// we allocate an AMF_UE_NGAP_ID or bind the association: if this UE
	// belongs to another AMF set we must leave no context behind, and
	// the RAN re-delivers the ORIGINAL InitialUEMessage to a peer AMF.
	// This is what lets the AMF Set scale without an SCTP LB in the path.
	if dec := decideReroute(identity, miKind, miHex, requestedNssai); dec.Reroute {
		if err := sendRerouteNASRequest(ctx, conn, stream,
			ranUeNgapID, env.Value, dec, log); err != nil {
			log.Error("ngap: reroute failed — serving locally instead",
				"peer", conn.RemoteAddr(), "err", err)
			// Fall through and serve: a failed reroute must not strand
			// the UE with no AMF at all.
		} else {
			return
		}
	}

	// 5GMM congestion control (TS 24.501 §5.3.10). Last point at
	// which refusing is nearly free — see admission.go.
	if !admit(adm, conn, ranUeNgapID, stream, log) {
		return
	}

	amfUeNgapID, err := gmm.AllocAMFUENGAPID()
	if err != nil {
		log.Error("ngap: alloc AMF_UE_NGAP_ID failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	// Bind the association so a later SMF-initiated N1/N2 downlink
	// can find this UE's gNB.
	gnbResolver.rememberUEConn(amfUeNgapID, conn, stream)

	outcome, err := disp.DispatchInitialRegistration(ctx,
		amfUeNgapID, ranUeNgapID, gnbID, regType, ueNgKSI, miKind, miHex, requestedNssai, ueSecurityCapability,
		uli, gnbResolver.gnbNonThreeGPP(conn.RemoteAddr()))
	if err != nil {
		log.Error("ngap: gmm dispatch failed",
			"peer", conn.RemoteAddr(),
			"amfUeNgapId", amfUeNgapID,
			"ranUeNgapId", ranUeNgapID, "err", err)
		return
	}
	if outcome.Kind == gmm.OutcomeNone {
		log.Debug("ngap: gmm produced no downlink payload",
			"peer", conn.RemoteAddr(), "amfUeNgapId", amfUeNgapID)
		return
	}

	if !sendInitialNASOutcome(conn, stream, outcome, log) {
		return
	}
	log.Debug("ngap: InitialUEMessage processed",
		"peer", conn.RemoteAddr(),
		"gnb", gnbID,
		"amfUeNgapId", amfUeNgapID,
		"ranUeNgapId", ranUeNgapID,
		"kind", outcome.Kind,
		"mi", miKind+":"+miHex)
}

// sendInitialNASOutcome applies the single NGAP encoding path used by
// both successful initial-registration progress and the mandatory
// protocol-error rejection. Both are DownlinkNASTransport procedures
// under TS 38.413 §8.6.2; keeping one wrapper path prevents the reject
// response from acquiring a test-only or non-codec wire format.
func sendInitialNASOutcome(conn IncomingConn, stream int, outcome *gmm.Outcome, log *slog.Logger) bool {
	pdu, err := encodeDownlinkNASTransport(
		outcome.AMFUENGAPID, outcome.RANUENGAPID, outcome.NASPDU)
	if err != nil {
		log.Error("ngap: encode DownlinkNASTransport failed", "err", err)
		return false
	}
	if err := conn.Send(pdu, stream); err != nil {
		log.Error("ngap: send DownlinkNASTransport failed",
			"peer", conn.RemoteAddr(), "err", err)
		return false
	}
	return true
}

// gnbIDResolver maps a peer SCTP address to the GlobalGnbIDHex the
// AMF learned from NG Setup. The NGAP Server implements this — the
// indirection is just to avoid an import cycle gmm→ngap→gmm.
type gnbIDResolver interface {
	GnbGlobalIDHex(peerAddr string) string
	// rememberUEConn binds a UE's AMF-UE-NGAP-ID to its live gNB
	// association so SMF-initiated downlinks can reach it.
	rememberUEConn(amfUeNgapID int64, conn IncomingConn, stream int)
	// gnbNonThreeGPP reports whether the association's NG Setup peer
	// identified itself as a non-3GPP interworking node (GlobalRANNodeID
	// choice globalN3IWF-ID, TS 38.413 §9.3.1.5).
	gnbNonThreeGPP(peerAddr string) bool
}

// NAS security header (TS 24.501 §9.1.1, §9.3).
const (
	epd5GMM                         = 0x7E // extended protocol discriminator, 5GS mobility management
	shtIntegrityProtected           = 0x01
	shtIntegrityProtectedNewContext = 0x03
	// TS 24.501 Table 8.2.6.1.1 marks these two Registration Request
	// fields mandatory. The names are the generated codec's stable
	// NASDecodeError IEName values, not ad-hoc wire offsets.
	registrationTypeAndKSIField = "RegistrationType5GS/NgKSI"
	registrationMobileIDField   = "MobileIdentity5GS"
)

// parseInitialRegistrationRequest peeks at the NAS-PDU to confirm it
// is a 5GMM Registration Request and pulls the IEs the AMF cares
// about. ok=false with a nil error means the PDU is something else
// (Service Request, Deregistration, etc.). A non-nil error is returned
// only when the generated message-type constant identified a
// Registration Request but its codec rejected the body; callers must
// apply TS 24.501 §5.5.1.2.8(b), not treat it as an unrelated message.
//
// requestedNssai is the decoded Requested NSSAI IE (TS 24.501
// §9.11.3.37) — nil when the UE omitted the IE (per §5.5.1.2.2 it is
// optional; the gmm layer then falls back to the default slice). A
// malformed IE makes the generated codec fail the entire Registration
// Request and is returned through protocolErr for §5.5.1.2.8(b).
//
// We deliberately use the spec's NAS dispatcher (DecodeNASMessage)
// rather than peeking at the message-type byte ourselves: it handles
// the EPD + Security-Header bytes (TS 24.501 §9.1) and returns a
// typed struct.
func parseInitialRegistrationRequest(nasPDU []byte) (regType uint8, ueNgKSI uint8, miKind, miHex string, requestedNssai []gmm.NssfSnssai, ueSecurityCapability []byte, ok bool, protocolErr error) {
	plain := initialNASPlaintext(nasPDU)
	msg, err := gennas.DecodeNASMessage(plain)
	if err != nil {
		// A generated message-type constant, rather than a raw numeric
		// literal, distinguishes malformed Registration Requests from
		// other undecodable initial NAS messages.
		if len(plain) >= 3 && plain[0] == epd5GMM && plain[1]&0x0F == 0 &&
			plain[2] == byte(gennas.MessageTypeRegistrationRequest) {
			return 0, 0, "", "", nil, nil, false, err
		}
		return 0, 0, "", "", nil, nil, false, nil
	}
	rr, isRR := msg.(*gennas.RegistrationRequest)
	if !isRR {
		return 0, 0, "", "", nil, nil, false, nil
	}
	regType = rr.RegistrationType5GS.Encode() & 0xF
	// NAS key set identifier IE (TS 24.501 §9.11.3.32): the ngKSI of the
	// context the UE currently holds, 7 = none — the AMF must select a
	// different one for the new challenge (§5.4.1.2.1).
	ueNgKSI = rr.NgKSI.KeySetIdentifier & 7
	miKind, miHex = describeMobileIdentity(rr.MobileIdentity5GS)
	if rr.RequestedNSSAI != nil {
		if parsed, err := gmm.ParseNSSAIValue(rr.RequestedNSSAI.Value); err == nil {
			requestedNssai = parsed
		}
	}
	if rr.UESecurityCapability != nil {
		ueSecurityCapability = append([]byte(nil), rr.UESecurityCapability.Value...)
	}
	return regType, ueNgKSI, miKind, miHex, requestedNssai, ueSecurityCapability, true, nil
}

// registrationRequestProtocolErrorCause maps codec diagnostics to the
// narrowest cause authorized by local TS 24.501. Clause 7.5.1 names a
// missing/syntactically-invalid mandatory IE as #96. Clause 5.5.1.2.8(b)
// permits #111 for a Registration Request protocol error for which no
// more specific class applies.
func registrationRequestProtocolErrorCause(err error) uint8 {
	var decodeErr *nasruntime.NASDecodeError
	if errors.As(err, &decodeErr) {
		switch decodeErr.IEName {
		case registrationTypeAndKSIField, registrationMobileIDField:
			return gmm.RejectCauseInvalidMandatoryInformation
		}
	}
	return gmm.RejectCauseProtocolErrorUnspecified
}

// initialNASPlaintext returns the plain NAS message carried by an
// initial NAS-PDU, unwrapping the security envelope when there is one.
//
// A UE that still holds a valid 5G NAS security context sends its
// INITIAL NAS message integrity protected (TS 24.501 §4.4.4.2), with
// the cleartext IEs unciphered (§4.4.6) — so both REGISTRATION REQUEST
// after a 5G-GUTI is assigned and SERVICE REQUEST arrive wrapped. The
// envelope (§9.1.1) is EPD ‖ SHT ‖ MAC(4) ‖ SQN, and the inner plain
// message starts at offset 7.
//
// Only the two integrity-protected-not-ciphered header types can be
// read here: SHT=1 (current context) and SHT=3 (new context, §9.3).
// Ciphered types carry nothing readable before key selection, and a
// plain message (SHT=0) is returned unchanged.
//
// The MAC is NOT verified here — this runs before the UE is resolved,
// so there is no security context to verify against yet. That is safe
// because neither caller trusts the content: the service-request path
// hands the original PDU to gmm, which performs the §5.6.1 integrity
// check under the stored context, and the registration path
// authenticates the UE with 5G-AKA before accepting anything. What
// this function must NOT do is drop the message: TS 24.501 §4.4.4.3
// requires the AMF to process an initial REGISTRATION REQUEST it
// cannot integrity-check as unauthenticated and run identification /
// authentication, never to discard it — a discard leaves the UE
// retransmitting into silence until T3510 expires.
func initialNASPlaintext(nasPDU []byte) []byte {
	const secureHeaderLen = 7
	if len(nasPDU) <= secureHeaderLen || nasPDU[0] != epd5GMM {
		return nasPDU
	}
	switch nasPDU[1] & 0x0F {
	case shtIntegrityProtected, shtIntegrityProtectedNewContext:
		return nasPDU[secureHeaderLen:]
	default:
		return nasPDU
	}
}

// peekInitialServiceRequest inspects a security-protected NAS-PDU for
// an inner SERVICE REQUEST and extracts the 4-byte 5G-TMSI from its
// 5G-S-TMSI (TS 24.501 §9.11.3.4 type-of-identity 4). Only
// SHT=1 (integrity protected, not ciphered) is peekable — exactly the
// protection an initial NAS message carries when the UE holds a valid
// security context (TS 24.501 §4.4.6: cleartext IEs, among them the
// 5G-S-TMSI, are sent unciphered). The MAC is NOT verified here; the
// gmm layer's DispatchServiceRequest performs the §5.6.1 integrity
// validation under the stored security context and discards the
// message on mismatch.
//
// Secure envelope layout (TS 24.501 §9.1.1): EPD ‖ SHT ‖ MAC(4) ‖
// SQN ‖ inner-plain-NAS, so the inner message starts at offset 7.
func peekInitialServiceRequest(nasPDU []byte) (tmsiHex string, ok bool) {
	inner := initialNASPlaintext(nasPDU)
	if len(inner) == len(nasPDU) {
		return "", false // not security-protected: not this path
	}
	msg, err := gennas.DecodeNASMessage(inner)
	if err != nil {
		return "", false
	}
	sr, isSR := msg.(*gennas.ServiceRequest)
	if !isSR || sr.STMSI5G == nil {
		return "", false
	}
	raw := sr.STMSI5G.Encode()
	// 5G-S-TMSI mobile identity (§9.11.3.4 figure 9.11.3.4.5): octet 1
	// type-of-identity=4, octets 2-3 AMF Set ID + Pointer, octets 4-7
	// the 5G-TMSI.
	if len(raw) != 7 || raw[0]&0x07 != 4 {
		return "", false
	}
	return hex.EncodeToString(raw[3:7]), true
}

// handleInitialServiceRequest routes a SERVICE REQUEST that arrived
// in an InitialUEMessage into the existing service-request machinery:
// the gmm layer resolves the UE by 5G-TMSI, integrity-checks the PDU
// against the stored security context (TS 24.501 §5.6.1), answers
// Service Accept and re-activates the user plane. The NEW
// RAN-UE-NGAP-ID / gNB association replaces the stale pre-idle
// binding.
func handleInitialServiceRequest(
	ctx context.Context,
	disp *gmm.Dispatcher,
	gnbResolver gnbIDResolver,
	conn IncomingConn,
	stream int,
	ranUeNgapID int64,
	tmsiHex string,
	nasPDU []byte,
	uli gmm.ULIParams,
	log *slog.Logger,
) {
	outcome, err := disp.DispatchServiceRequestInitial(ctx, tmsiHex, ranUeNgapID, nasPDU)
	if err != nil {
		// Unknown/stale 5G-TMSI or failed integrity check — discarded
		// (§5.6.1; no NAS answer can be protected without a resolved
		// security context).
		log.Warn("ngap: initial Service Request dropped",
			"peer", conn.RemoteAddr(), "tmsi", tmsiHex, "err", err)
		return
	}
	// Bind the UE's live association to the NEW connection so the
	// Service Accept and later SMF-initiated downlinks reach it.
	gnbResolver.rememberUEConn(outcome.AMFUENGAPID, conn, stream)

	// Persist the reported cell (TS 38.413 §9.3.1.16) — best-effort.
	if !uli.Empty() {
		if err := disp.DispatchULIUpdate(ctx, outcome.AMFUENGAPID, uli); err != nil {
			log.Warn("ngap: ULI update failed (continuing)",
				"amfUeNgapId", outcome.AMFUENGAPID, "err", err)
		}
	}

	if outcome.Kind == gmm.OutcomeNone {
		if outcome.DrainPending {
			disp.RunPendingProcedures(ctx, outcome.AMFUENGAPID)
		}
		return
	}
	pdu, err := encodeDownlinkNASTransport(outcome.AMFUENGAPID, ranUeNgapID, outcome.NASPDU)
	if err != nil {
		log.Error("ngap: encode DownlinkNASTransport (initial Service Request) failed", "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		log.Error("ngap: send DownlinkNASTransport (initial Service Request) failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	log.Debug("ngap: initial Service Request served",
		"peer", conn.RemoteAddr(), "amfUeNgapId", outcome.AMFUENGAPID,
		"ranUeNgapId", ranUeNgapID, "kind", outcome.Kind)
	if outcome.DrainPending {
		// The NAS signalling connection is back — run any
		// network-initiated procedure queued while the UE was CM-IDLE
		// (page-then-send, TS 24.501 §5.4.4.1). After the Service
		// Accept send so the downlink order matches the DL NAS COUNT
		// order.
		disp.RunPendingProcedures(ctx, outcome.AMFUENGAPID)
	}
}

// describeMobileIdentity peels the first byte of MobileIdentity5GS
// (TS 24.501 §9.11.3.4) to identify the type:
//
//	bits 3..1 of byte 0 = type-of-identity:
//	   1 = SUCI
//	   2 = 5G-GUTI
//	   3 = IMEI
//	   4 = 5G-S-TMSI
//	   5 = IMEISV
//	   6 = MAC address (Rel-16+)
//	   7 = EUI-64 (Rel-17+)
func describeMobileIdentity(mi gennas.MobileIdentity5GS) (kind, hexStr string) {
	if mi == nil {
		return "EMPTY", ""
	}
	raw := mi.Encode()
	if len(raw) == 0 {
		return "EMPTY", ""
	}
	t := raw[0] & 0x07
	switch t {
	case 1:
		kind = "SUCI"
	case 2:
		kind = "GUTI"
	case 3:
		kind = "IMEI"
	case 4:
		kind = "5G-S-TMSI"
	case 5:
		kind = "IMEISV"
	case 6:
		kind = "MAC"
	case 7:
		kind = "EUI64"
	default:
		kind = fmt.Sprintf("TYPE(%d)", t)
	}
	return kind, hex.EncodeToString(raw)
}

// encodeDownlinkNASTransport builds a DownlinkNASTransport PDU
// carrying the supplied NAS payload. TS 38.413 §9.2.5.3 mandates
// AMF_UE_NGAP_ID, RAN_UE_NGAP_ID, and NAS-PDU; the other IEs are
// optional and not used in slice 2a.
func encodeDownlinkNASTransport(amfUeNgapID, ranUeNgapID int64, nasPayload []byte) ([]byte, error) {
	amfID := genngap.AMFUENGAPID(amfUeNgapID)
	ranID := genngap.RANUENGAPID(ranUeNgapID)
	pdu := genngap.NASPDU(append([]byte(nil), nasPayload...))

	msg := genngap.DownlinkNASTransport{
		ProtocolIEs: []genngap.DownlinkNASTransportIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present:     genngap.DownlinkNASTransportIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &amfID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present:     genngap.DownlinkNASTransportIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ranID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdNASPDU),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present: genngap.DownlinkNASTransportIEsValuePresentNASPDU,
					NASPDU:  &pdu,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal DownlinkNASTransport: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeDownlinkNASTransport,
		Criticality:   wire.CriticalityIgnore, // TS 38.413 §9.4 Table 9.4-1 — DownlinkNASTransport is criticality=ignore
		Value:         inner,
	})
}
