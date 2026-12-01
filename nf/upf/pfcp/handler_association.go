// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_association.go — PFCP node-level (non-session) handlers:
//
//	§7.4.4.1  Association Setup Request           (handleAssociationSetup)
//	§7.4.4.5  Association Release Request         (handleAssociationRelease)
//	§7.4.6    Session Set Deletion Request        (handleSessionSetDeletion)
//
// These three share the property that they either establish, release,
// or operate at the granularity of the PFCP association — not a single
// SEID — so they live together away from the per-§7.5 session handlers.
package pfcp

import (
	"bytes"
	"net"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// handleAssociationSetup implements TS 29.244 §7.4.4.1.
//
// §7.3.4.1 (verbatim): "The PFCP Association Setup procedure is
// used to setup an association between two PFCP entities."
//
// Mandatory Request IEs (§7.3.4.2): Node ID (§8.2.38), Recovery
// Time Stamp (§8.2.3). Response mirrors + adds Cause (§8.2.1).
func (h *Handler) handleAssociationSetup(hdr *runtime.Header, payload []byte, peer *net.UDPAddr) {
	defer h.traceHandler("association_setup", peer)()

	var req genpfcp.AssociationSetupRequest
	if err := req.Decode(payload); err != nil {
		h.log.Warnf("association setup decode from %s: %v", peer, err)
		return
	}
	h.log.Infof("PFCP Association Setup from %s nodeID=%s (TS 29.244 §7.4.4.1)",
		peer, formatNodeID(&req.NodeID))

	// Rel-19 TSC — §7.4.4.1 Clock Drift Control Information: the CP
	// requests time-offset / cumulative-rateRatio reporting for
	// external (g)PTP time domains. Arm the §7.4.5.1 Node Report
	// path (see handler_node_report.go ReportClockDrift).
	if len(req.ClockDriftControlInformation) > 0 {
		flags := byte(0)
		if v := req.ClockDriftControlInformation[0].RequestedClockDriftInformation.Value; len(v) >= 1 {
			flags = v[0]
		}
		h.mu.Lock()
		h.clockDriftArmed = flags&0x03 != 0
		h.assocPeer = peer
		h.mu.Unlock()
		h.log.Infof("Clock drift reporting armed (RRTO=%d RRCR=%d) toward %s (§8.2.145)",
			flags&0x01, flags>>1&0x01, peer)
	}

	// §8.2.65 Recovery Time Stamp tracking — "the UTC time when the
	// PFCP entity started". A DIFFERENT value from a peer we already
	// hold an association with means the CP restarted and lost its
	// session state; the stale sessions it owned here are torn down
	// (restoration procedures per TS 23.007).
	cpRTS := req.RecoveryTimeStamp.Value
	peerKey := peer.IP.String()
	h.mu.Lock()
	prevRTS, seen := h.cpRecoveryTS[peerKey]
	h.cpRecoveryTS[peerKey] = cpRTS
	var victims []*HandlerSession
	if seen && prevRTS != cpRTS {
		for upSEID, sess := range h.sessions {
			if sess.Peer != nil && sess.Peer.IP.Equal(peer.IP) {
				victims = append(victims, sess)
				delete(h.sessions, upSEID)
				if sess.IMSI != "" {
					delete(h.byIMSI, imsiPduKey{sess.IMSI, sess.PDUSessionID})
				}
			}
		}
	}
	h.mu.Unlock()
	if len(victims) > 0 {
		h.log.Warnf("PFCP peer %s restarted (Recovery Time Stamp %d → %d) — tearing down %d stale session(s) (§8.2.65)",
			peer, prevRTS, cpRTS, len(victims))
		for _, v := range victims {
			h.tearDownSession(v)
		}
	}

	// §7.4.4.1 UP Function Features (§8.2.25): advertise exactly what
	// this UP function implements. FTUP (octet 5 bit 5) — F-TEID
	// allocation in the UP function: the §7.5.2 establishment path
	// honours PDI F-TEID CH=1 and returns the allocation in §7.5.3
	// Created PDR. No other feature bit is claimed.
	const featFTUP = 0x10 // octet 5 bit 5
	features := &genpfcp.UPFunctionFeatures{Value: []byte{featFTUP, 0x00}}

	resp := &genpfcp.AssociationSetupResponse{
		SequenceNumber: hdr.SequenceNumber,
		NodeID: genpfcp.NodeID{
			Type: 0, // §8.2.38 IPv4
			IPv4: h.nodeIPv4,
		},
		Cause: genpfcp.Cause{Value: CauseRequestAccepted}, // §8.2.1
		RecoveryTimeStamp: genpfcp.RecoveryTimeStamp{
			Value: h.recoveryTS, // §8.2.65 — process-start, stable across the run
		},
		UPFunctionFeatures: features,
	}
	out, err := stripHeader(resp)
	if err != nil {
		h.log.Warnf("association setup response encode: %v", err)
		return
	}
	_ = h.t.SendResponse(peer, genpfcp.MessageTypeAssociationSetupResponse, 0,
		hdr.SequenceNumber, out)
}

// handleAssociationRelease implements TS 29.244 v19.5.0 §7.4.4.5
// PFCP Association Release Request, with the receiver-side bulk-
// session-delete semantics mandated by §6.2.8.3:
//
//	"When the UP function receives a PFCP Association Release Request,
//	 the UP function shall delete all the PFCP sessions related to that
//	 PFCP association locally, unless the MPAS feature (clause 5.22.3)
//	 is used … shall send a PFCP Association Release Response with a
//	 successful cause."
//
// We don't advertise MPAS (§5.22.3) so the simple per-association
// teardown path applies. One association per peer in our model
// (HandlerSession.Peer carries the §7.5.2 establish source); match by
// peer IP and tear down every session whose Peer matches.
//
// Cause=#1 (Request accepted) is correct even if the request matches
// zero local sessions — §6.2.8.3 doesn't condition the success cause
// on a non-empty match. Response shape per §7.4.4.6 is NodeID + Cause.
func (h *Handler) handleAssociationRelease(hdr *runtime.Header, payload []byte, peer *net.UDPAddr) {
	defer h.traceHandler("association_release", peer)()

	var req genpfcp.AssociationReleaseRequest
	if err := req.Decode(payload); err != nil {
		h.log.Warnf("association release decode from %s: %v", peer, err)
		return
	}
	h.log.Infof("PFCP Association Release Request from %s nodeID=%s (TS 29.244 §7.4.4.5)",
		peer, formatNodeID(&req.NodeID))

	// Snapshot the matching sessions under the lock, drop them from
	// the maps, then run teardown without the lock held (each
	// tearDownSession call dispatches into the cgo bridge which can
	// block — never hold h.mu across a cgo dispatch).
	var victims []*HandlerSession
	h.mu.Lock()
	delete(h.cpRecoveryTS, peer.IP.String())
	for upSEID, sess := range h.sessions {
		if sess.Peer != nil && peer != nil && sess.Peer.IP.Equal(peer.IP) {
			victims = append(victims, sess)
			delete(h.sessions, upSEID)
			if sess.IMSI != "" {
				delete(h.byIMSI, imsiPduKey{sess.IMSI, sess.PDUSessionID})
			}
		}
	}
	h.mu.Unlock()

	for _, v := range victims {
		h.tearDownSession(v)
	}
	h.log.Infof("PFCP Association Release: tore down %d session(s) for peer %s (TS 29.244 §6.2.8.3)",
		len(victims), peer)

	resp := &genpfcp.AssociationReleaseResponse{
		SequenceNumber: hdr.SequenceNumber,
		NodeID: genpfcp.NodeID{
			Type: 0, // §8.2.38 IPv4
			IPv4: h.nodeIPv4,
		},
		Cause: genpfcp.Cause{Value: 1}, // §8.2.1 "Request accepted (success)"
	}
	out, err := stripHeader(resp)
	if err != nil {
		h.log.Warnf("association release response encode: %v", err)
		return
	}
	_ = h.t.SendResponse(peer, genpfcp.MessageTypeAssociationReleaseResponse, 0,
		hdr.SequenceNumber, out)
}

// handleSessionSetDeletion implements TS 29.244 v19.5.0 §7.4.6 PFCP
// Session Set Deletion Request:
//
//	"The PFCP Session Set Deletion Request shall be sent … by the CP
//	 function to request the UP function to delete the PFCP sessions
//	 affected by a partial failure."
//
// The carried §8.2.61 FQ-CSID list identifies which sessions to
// release, scoped to NF-level identifiers (SGW-C / PGW-C/SMF / UPF /
// TWAN / ePDG / MME — there is no (R)AN variant). §7.5.2 Establishment
// stores any CP-side FQ-CSID IEs on the HandlerSession; this handler
// tears down every session whose stored FQ-CSID matches one carried
// in the request. Zero matches still answer Cause=#1 — §7.4.6 does
// not condition success on a non-empty match.
//
// Response shape per §7.4.6.2 is NodeID + Cause.
func (h *Handler) handleSessionSetDeletion(hdr *runtime.Header, payload []byte, peer *net.UDPAddr) {
	defer h.traceHandler("session_set_deletion", peer)()

	var req genpfcp.SessionSetDeletionRequest
	if err := req.Decode(payload); err != nil {
		h.log.Warnf("session set deletion decode from %s: %v", peer, err)
		return
	}

	// Match by raw §8.2.61 encoding equality — the FQ-CSID IE is a
	// (node-ID type, node address, CSID list) tuple; the CP that
	// allocated it re-sends the identical bytes when releasing.
	var victims []*HandlerSession
	if len(req.FQCSID) > 0 {
		h.mu.Lock()
		for upSEID, sess := range h.sessions {
			if !sessionMatchesAnyFQCSID(sess, req.FQCSID) {
				continue
			}
			victims = append(victims, sess)
			delete(h.sessions, upSEID)
			if sess.IMSI != "" {
				delete(h.byIMSI, imsiPduKey{sess.IMSI, sess.PDUSessionID})
			}
		}
		h.mu.Unlock()
	}
	for _, v := range victims {
		h.tearDownSession(v)
	}
	h.log.Infof("PFCP Session Set Deletion Request from %s nodeID=%s fqcsids=%d → %d session(s) released (TS 29.244 §7.4.6.1 / §8.2.61)",
		peer, formatNodeID(&req.NodeID), len(req.FQCSID), len(victims))

	resp := &genpfcp.SessionSetDeletionResponse{
		SequenceNumber: hdr.SequenceNumber,
		NodeID: genpfcp.NodeID{
			Type: 0, // §8.2.38 IPv4
			IPv4: h.nodeIPv4,
		},
		Cause: genpfcp.Cause{Value: CauseRequestAccepted}, // §8.2.1
	}
	out, err := stripHeader(resp)
	if err != nil {
		h.log.Warnf("session set deletion response encode: %v", err)
		return
	}
	_ = h.t.SendResponse(peer, genpfcp.MessageTypeSessionSetDeletionResponse, 0,
		hdr.SequenceNumber, out)
}

// sessionMatchesAnyFQCSID reports whether any FQ-CSID stored on the
// session at §7.5.2 Establishment byte-equals one of the FQ-CSIDs in
// a §7.4.6 Session Set Deletion Request.
func sessionMatchesAnyFQCSID(sess *HandlerSession, want []genpfcp.FQCSID) bool {
	for _, have := range sess.CSIDs {
		for i := range want {
			if bytes.Equal(have, want[i].Value) {
				return true
			}
		}
	}
	return false
}
