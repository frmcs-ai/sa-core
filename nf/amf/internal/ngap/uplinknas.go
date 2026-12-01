// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"context"
	"log/slog"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodeUplinkNASTransport identifies the UplinkNASTransport
// elementary procedure (TS 38.413 §9.4 Table 9.4-1 — id-UplinkNASTransport = 46).
const procCodeUplinkNASTransport = 46

// handleUplinkNASTransport processes one NGAP UplinkNASTransport
// (TS 38.413 §8.6.4). Extracts (AMF_UE_NGAP_ID, RAN_UE_NGAP_ID,
// NAS-PDU) and routes the inner NAS into the gmm dispatcher: plain
// NAS (Authentication Response) directly, security-wrapped NAS via
// DispatchSecuredUplink, which routes by UE state + inner message
// type (SMComplete, RegComplete, ServiceRequest, UL NAS Transport).
// ueConnRegistrar binds a UE's AMF-UE-NGAP-ID to its live gNB
// association (implemented by *Server).
type ueConnRegistrar interface {
	rememberUEConn(amfUeNgapID int64, conn IncomingConn, stream int)
	encodeInitialContextSetupRequest(out *gmm.Outcome) ([]byte, error)
}

func handleUplinkNASTransport(
	ctx context.Context,
	disp *gmm.Dispatcher,
	reg ueConnRegistrar,
	conn IncomingConn,
	env *wire.Envelope,
	stream int,
	log *slog.Logger,
) {
	if env.Type != wire.InitiatingMessage {
		log.Warn("ngap: UplinkNASTransport not an initiating message",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}
	var ul genngap.UplinkNASTransport
	if err := ul.UnmarshalAPER(env.Value); err != nil {
		log.Error("ngap: UplinkNASTransport decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	var (
		amfID  int64
		ranID  int64
		nasPDU []byte
		uli    gmm.ULIParams
	)
	for i := range ul.ProtocolIEs {
		ie := &ul.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				ranID = int64(*ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdNASPDU):
			if ie.Value.NASPDU != nil {
				nasPDU = []byte(*ie.Value.NASPDU)
			}
		case int64(genngap.IdUserLocationInformation):
			// TS 38.413 §9.2.5.3 — User Location Information (mandatory
			// on UplinkNASTransport), decoded per §9.3.1.16 (NR choice)
			// and persisted on the UECtx below.
			uli, _ = parseULINR(ie.Value.UserLocationInformation)
		}
	}
	if amfID == 0 || ranID == 0 || len(nasPDU) == 0 {
		log.Warn("ngap: UplinkNASTransport missing mandatory IE",
			"peer", conn.RemoteAddr(),
			"amfId", amfID, "ranId", ranID, "nasBytes", len(nasPDU))
		return
	}
	// Refresh the UE→association binding: the UE may have re-attached
	// via a different gNB, or this AMF pod just took over from a dead
	// peer and is learning the association for the first time.
	reg.rememberUEConn(amfID, conn, stream)

	// Persist the reported cell (TS 38.413 §9.3.1.16) before the NAS
	// routing so location consumers see the position the NAS message
	// was sent from. Best-effort — a failed update never blocks NAS.
	if !uli.Empty() {
		if err := disp.DispatchULIUpdate(ctx, amfID, uli); err != nil {
			log.Warn("ngap: ULI update failed (continuing)",
				"peer", conn.RemoteAddr(), "amfId", amfID, "err", err)
		}
	}

	// Two paths into the gmm dispatcher:
	//   1. Plain NAS (SHT = 0): typically Authentication Response —
	//      the only NAS message the AMF receives unprotected
	//      post-InitialUEMessage (TS 24.501 §4.4.4.2).
	//   2. Security-wrapped NAS (SHT >= 1): SMComplete, RegComplete,
	//      ServiceRequest, etc. The outer security header is opaque
	//      at the NGAP layer; the gmm dispatcher loads the UE's
	//      stored security context and unwraps.
	if len(nasPDU) == 0 {
		return
	}

	var outcome *gmm.Outcome
	var err2 error

	// Decode the outer to detect plain vs secure (EPD + SHT).
	if isPlainNAS(nasPDU) {
		msg, err := gennas.DecodeNASMessage(nasPDU)
		if err != nil {
			log.Warn("ngap: plain NAS decode failed",
				"peer", conn.RemoteAddr(), "amfId", amfID, "err", err)
			return
		}
		switch m := msg.(type) {
		case *gennas.AuthenticationResponse:
			var resStar []byte
			if m.AuthenticationResponseParameter != nil {
				resStar = append([]byte(nil), m.AuthenticationResponseParameter.EncodeBytes()...)
			}
			outcome, err2 = disp.DispatchAuthenticationResponse(ctx, amfID, ranID, resStar)
		case *gennas.AuthenticationFailure:
			// Plain because the authentication procedure is still
			// running — no NAS security context is active yet
			// (TS 24.501 §5.4.1.3.6). Cause #21 "synch failure"
			// carries the AUTS re-synchronisation token in the
			// Authentication failure parameter IE (§9.11.3.14).
			var auts []byte
			if m.AuthenticationFailureParameter != nil {
				auts = append([]byte(nil), m.AuthenticationFailureParameter.AUTS...)
			}
			outcome, err2 = disp.DispatchAuthenticationFailure(ctx, amfID, ranID, m.Cause5GMM.Value, auts)
		case *gennas.IdentityResponse:
			// Plain because the identification procedure runs
			// pre-authentication (TS 24.501 §5.4.3.3 — the UE answers
			// an IDENTITY REQUEST sent before any security context
			// exists). The 5GS mobile identity is handed to the gmm
			// layer in the same (kind, hex) shape the InitialUEMessage
			// handler produces.
			miKind, miHex := describeMobileIdentity(m.MobileIdentity5GS)
			outcome, err2 = disp.DispatchIdentityResponse(ctx, amfID, ranID, miKind, miHex)
		default:
			log.Warn("ngap: unexpected plain-NAS message",
				"peer", conn.RemoteAddr(), "amfId", amfID, "msgType", typeOf(msg))
			return
		}
	} else {
		// Security-wrapped: peek at the inner message type by looking
		// at the byte at offset 9 (after EPD + SHT + 4-byte MAC + SQN
		// + EPD + SHT). For ciphered messages the inner is opaque
		// until decrypt; route by the UE's current state instead.
		// We let the dispatcher figure out which handler applies.
		outcome, err2 = disp.DispatchSecuredUplink(ctx, amfID, ranID, nasPDU)
	}

	if err2 != nil {
		log.Error("ngap: gmm dispatch (uplink)",
			"peer", conn.RemoteAddr(), "amfId", amfID, "err", err2)
		return
	}
	if outcome == nil || outcome.Kind == gmm.OutcomeNone {
		log.Debug("ngap: uplink dispatched, no downlink",
			"peer", conn.RemoteAddr(), "amfId", amfID)
		if outcome != nil && outcome.DrainPending {
			disp.RunPendingProcedures(ctx, amfID)
		}
		return
	}
	var (
		pdu []byte
		err error
	)
	if outcome.Kind == gmm.OutcomeInitialContextSetup {
		pdu, err = reg.encodeInitialContextSetupRequest(outcome)
	} else {
		pdu, err = encodeDownlinkNASTransport(outcome.AMFUENGAPID, outcome.RANUENGAPID, outcome.NASPDU)
	}
	if err != nil {
		log.Error("ngap: encode uplink follow-up", "kind", outcome.Kind, "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		log.Error("ngap: send uplink follow-up failed", "kind", outcome.Kind, "err", err)
		return
	}
	log.Info("ngap: uplink dispatched + downlink sent",
		"peer", conn.RemoteAddr(),
		"amfId", amfID,
		"kind", outcome.Kind)
	if outcome.DrainPending {
		// The UE re-established its NAS signalling connection — run the
		// procedures queued while it was CM-IDLE (page-then-send,
		// TS 24.501 §5.4.4.1). After the downlink send so the DL NAS
		// COUNT order matches the wire order.
		disp.RunPendingProcedures(ctx, amfID)
	}
}

// isPlainNAS returns true if the PDU is a plain (un-security-wrapped)
// NAS message. TS 24.501 §9.1.1: byte 0 is the EPD (0x7E for 5GMM),
// byte 1 is the SHT — 0x00 means "plain NAS message".
func isPlainNAS(pdu []byte) bool {
	return len(pdu) >= 2 && pdu[0] == 0x7E && pdu[1] == 0x00
}

func typeOf(v any) string {
	if v == nil {
		return "<nil>"
	}
	return faux(v)
}

// faux returns a compact type name for log lines without pulling in
// the heavy reflect.TypeOf-style formatting.
func faux(v any) string {
	switch v.(type) {
	case *gennas.AuthenticationRequest:
		return "AuthenticationRequest"
	case *gennas.AuthenticationResponse:
		return "AuthenticationResponse"
	case *gennas.AuthenticationFailure:
		return "AuthenticationFailure"
	case *gennas.SecurityModeCommand:
		return "SecurityModeCommand"
	case *gennas.SecurityModeComplete:
		return "SecurityModeComplete"
	case *gennas.RegistrationRequest:
		return "RegistrationRequest"
	case *gennas.RegistrationAccept:
		return "RegistrationAccept"
	case *gennas.RegistrationComplete:
		return "RegistrationComplete"
	case *gennas.DeregistrationRequestUEOriginating:
		return "DeregistrationRequestUEOriginating"
	case *gennas.IdentityRequest:
		return "IdentityRequest"
	case *gennas.IdentityResponse:
		return "IdentityResponse"
	}
	return "<unknown>"
}
