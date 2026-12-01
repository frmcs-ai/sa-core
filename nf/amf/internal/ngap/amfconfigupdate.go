// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// amfconfigupdate.go — the AMF Configuration Update procedure
// (TS 38.413 §8.7.3), used here to re-broadcast a changed Relative
// AMF Capacity (§9.3.1.32, INTEGER 0..255) to every connected gNB:
// "If the Relative AMF Capacity IE is included in the AMF
// CONFIGURATION UPDATE message, the NG-RAN node may use it as defined
// in TS 23.501" (§8.7.3.2) — i.e. to re-balance UEs across the AMF
// set. The capacity value itself is derived from the NWDAF NF_LOAD
// analytics by the capacity poller (nf/amf/capacity.go); this file is
// pure NGAP.
//
// The procedure is non-UE-associated: procedure code 0
// (id-AMFConfigurationUpdate), criticality reject (§9.4 Table 9.4-1).
// The NG-RAN node answers with AMF CONFIGURATION UPDATE ACKNOWLEDGE
// (§9.2.6.8) or FAILURE (§9.2.6.9); both are logged — a gNB that
// ignores the update simply keeps balancing on the old weight, and
// the next NG Setup re-delivers the current value anyway.
package ngap

import (
	"fmt"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodeAMFConfigurationUpdate — TS 38.413 §9.4 Table 9.4-1,
// id-AMFConfigurationUpdate = 0.
const procCodeAMFConfigurationUpdate = 0

// AssociationCount returns the number of live gNB associations this
// AMF terminates. Cheap and non-blocking so it can back a saturation
// source sampled on every scrape — N2 associations are one of the
// three things that bind an AMF (see docs/N2-SCALING-ARCHITECTURE.md).
func (s *Server) AssociationCount() int {
	s.gnbConnMu.RLock()
	defer s.gnbConnMu.RUnlock()
	return len(s.gnbConn)
}

// RelativeCapacity returns the capacity currently advertised in NG
// Setup Responses (the configured value until a poller update).
func (s *Server) RelativeCapacity() uint8 {
	s.capMu.RLock()
	defer s.capMu.RUnlock()
	return s.relCapacity
}

// UpdateRelativeCapacity sets the Relative AMF Capacity this server
// advertises and, when the value changed, re-broadcasts it to every
// live gNB association via AMF Configuration Update (TS 38.413
// §8.7.3.2). Future NG Setup Responses carry the new value either
// way. Returns the number of gNBs the update was sent to.
func (s *Server) UpdateRelativeCapacity(v uint8) (int, error) {
	s.capMu.Lock()
	changed := s.relCapacity != v
	s.relCapacity = v
	s.capMu.Unlock()
	if !changed {
		return 0, nil
	}

	pdu, err := encodeAMFConfigurationUpdateCapacity(v)
	if err != nil {
		return 0, err
	}
	sent := s.broadcast(pdu)
	s.log.Info("ngap: AMF Configuration Update broadcast (Relative AMF Capacity)",
		"capacity", v, "gnbs", sent)
	return sent, nil
}

// broadcast sends one non-UE-associated PDU to every live gNB
// association and returns how many accepted it. The association set is
// snapshotted under the lock and sent without it, so a slow or dead
// peer cannot block registration of new gNBs. A per-peer send failure
// is logged and skipped: this is best-effort by design, because every
// configuration item it carries is also re-delivered by the next NG
// Setup (§8.7.3.2).
func (s *Server) broadcast(pdu []byte) int {
	type target struct {
		conn   IncomingConn
		stream int
	}
	var targets []target
	s.gnbConnMu.RLock()
	for _, a := range s.gnbConn {
		targets = append(targets, target{a.conn, a.stream})
	}
	s.gnbConnMu.RUnlock()

	sent := 0
	for _, t := range targets {
		if err := t.conn.Send(pdu, t.stream); err != nil {
			s.log.Warn("ngap: AMF Configuration Update send failed",
				"peer", t.conn.RemoteAddr(), "err", err)
			continue
		}
		sent++
	}
	return sent
}

// currentIdentity returns the AMF identity with the live capacity
// value folded in — the NG Setup handler consumes this so a capacity
// update is reflected in every subsequent NG Setup Response.
func (s *Server) currentIdentity() AMFIdentity {
	id := s.identity
	id.RelativeAMFCapacity = s.RelativeCapacity()
	return id
}

// encodeAMFConfigurationUpdateCapacity builds an AMF CONFIGURATION
// UPDATE (TS 38.413 §9.2.6.7) carrying only the optional Relative AMF
// Capacity IE (criticality ignore per the §9.2.6.7 table) — every
// omitted IE means "unchanged" (§8.7.3.2).
func encodeAMFConfigurationUpdateCapacity(v uint8) ([]byte, error) {
	capacity := genngap.RelativeAMFCapacity(v)
	msg := &genngap.AMFConfigurationUpdate{
		ProtocolIEs: []genngap.AMFConfigurationUpdateIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdRelativeAMFCapacity),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.AMFConfigurationUpdateIEsValue{
					Present:             genngap.AMFConfigurationUpdateIEsValuePresentRelativeAMFCapacity,
					RelativeAMFCapacity: &capacity,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal AMFConfigurationUpdate: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeAMFConfigurationUpdate,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1 — AMFConfigurationUpdate criticality=reject
		Value:         inner,
	})
}

// handleAMFConfigurationUpdateOutcome consumes the gNB's answer to a
// capacity broadcast: ACKNOWLEDGE (§9.2.6.8, successful outcome) or
// FAILURE (§9.2.6.9). Log-only — see the package comment.
func (s *Server) handleAMFConfigurationUpdateOutcome(conn IncomingConn, env *wire.Envelope) {
	switch env.Type {
	case wire.SuccessfulOutcome:
		s.log.Info("ngap: AMF Configuration Update acknowledged",
			"peer", conn.RemoteAddr())
	case wire.UnsuccessfulOutcome:
		s.log.Warn("ngap: AMF Configuration Update failed at gNB",
			"peer", conn.RemoteAddr())
	default:
		s.log.Warn("ngap: unexpected AMF Configuration Update message type",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
	}
}

// SetProcedureObserver installs a hook called once per inbound NGAP
// PDU; the returned closure runs when handling completes. Used by the
// AMF to feed in-flight and latency saturation sources without this
// package depending on the observability layer. Call before Run.
func (s *Server) SetProcedureObserver(fn func() func()) { s.observeProc = fn }
