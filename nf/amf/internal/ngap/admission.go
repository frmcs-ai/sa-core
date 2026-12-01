// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
)

// Admission is the 5GMM congestion-control call site (TS 24.501
// §5.3.10) — the seam between a decision made elsewhere and the one
// place in the AMF where a new registration can still be refused
// cheaply.
//
// Two funcs rather than an interface, matching the NASCodec idiom
// already used through gmm.Config: the decision lives in
// internal/congestion and the encoding in the generated NAS codec, and
// neither should have to know about the other.
type Admission struct {
	// Decide answers one registration attempt: the T3346 back-off to
	// signal, and whether to shed. Called once per InitialUEMessage
	// carrying a Registration Request, so it must be cheap and
	// lock-free — congestion.Controller.ShouldReject is an atomic load
	// and a random draw.
	Decide func() (time.Duration, bool)

	// Encode builds the Registration Reject PDU carrying cause #22 and
	// the back-off as a GPRS Timer 2 IE.
	Encode func(backoff time.Duration) ([]byte, error)
}

// admit runs the congestion decision. It returns false when the
// attempt was shed, having already sent the reject.
//
// # WHY IT IS HERE AND NOT IN THE GMM DISPATCHER
//
// This is the last point at which refusing costs almost nothing. One
// step later the AMF has allocated an AMF_UE_NGAP_ID, bound the UE to
// its gNB association and written a UE record to the UDSF — and at
// that point shedding has already spent the capacity it exists to
// protect. Under a recovery storm, where the whole point is that
// demand exceeds capacity by 10-50x, a reject that costs a store write
// is not shedding load, it is doing the work and then discarding it.
//
// So the sequence is deliberate: parse, decide reroute (a UE that
// belongs to another AMF set must leave nothing behind here either),
// then admit — and only then allocate and persist.
//
// The ID is allocated locally for the DownlinkNASTransport wrapper and
// nothing else: no rememberUEConn, no dispatch, no record. It is a
// random 40-bit draw that is never stored, so it cannot leak.
func admit(
	adm *Admission,
	conn IncomingConn,
	ranUeNgapID int64,
	stream int,
	log *slog.Logger,
) bool {
	if adm == nil || adm.Decide == nil || adm.Encode == nil {
		return true
	}
	backoff, shed := adm.Decide()
	if !shed {
		return true
	}

	amfUeNgapID, err := gmm.AllocAMFUENGAPID()
	if err != nil {
		// Cannot address a DownlinkNASTransport without one. Dropping
		// is the right failure: the UE's own T3510 expires and it
		// retries, which is exactly the behaviour a reject would have
		// produced, only less politely.
		log.Error("ngap: congestion reject dropped — no AMF_UE_NGAP_ID",
			"peer", conn.RemoteAddr(), "err", err)
		return false
	}
	nasPDU, err := adm.Encode(backoff)
	if err != nil {
		log.Error("ngap: encode congestion reject failed",
			"peer", conn.RemoteAddr(), "err", err)
		return false
	}
	pdu, err := encodeDownlinkNASTransport(amfUeNgapID, ranUeNgapID, nasPDU)
	if err != nil {
		log.Error("ngap: encode DownlinkNASTransport (congestion) failed", "err", err)
		return false
	}
	if err := conn.Send(pdu, stream); err != nil {
		log.Error("ngap: send congestion reject failed",
			"peer", conn.RemoteAddr(), "err", err)
		return false
	}
	log.Info("ngap: registration shed — 5GMM congestion",
		"peer", conn.RemoteAddr(), "ranUeNgapId", ranUeNgapID,
		"backoff", backoff)
	return false
}

// SetAdmission installs the congestion-control seam. nil (the default)
// admits everything.
//
// Called during wiring, before Start, like the other Set* surfaces on
// the Server — the field is read on the dispatch path and is not
// guarded, so changing it on a running server would race.
func (s *Server) SetAdmission(a *Admission) { s.admission = a }
