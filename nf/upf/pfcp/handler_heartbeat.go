// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_heartbeat.go — TS 29.244 §7.4.2 Heartbeat Request handler.
package pfcp

import (
	"net"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// handleHeartbeat implements TS 29.244 §7.4.2.
//
// §7.4.2.1 (verbatim): "The PFCP Heartbeat Request message shall
// be sent by a PFCP entity to another PFCP entity to find out if
// the peer PFCP entity is alive."
//
// Mandatory IE: §8.2.65 Recovery Time Stamp (NTP). We answer with
// our own Recovery Time Stamp — on the response the peer reads
// it to detect local restart.
func (h *Handler) handleHeartbeat(hdr *runtime.Header, _ []byte, peer *net.UDPAddr) {
	defer h.traceHandler("heartbeat", peer)()

	// Build §7.4.2 Response via generated codec. The Recovery Time
	// Stamp is the handler's process-start value (§8.2.65 — "the UTC
	// time when the PFCP entity started"), fixed across the process
	// lifetime so the peer detects our restart by it CHANGING.
	resp := &genpfcp.HeartbeatResponse{
		SequenceNumber:    hdr.SequenceNumber,
		RecoveryTimeStamp: genpfcp.RecoveryTimeStamp{Value: h.recoveryTS},
	}
	payload, err := stripHeader(resp)
	if err != nil {
		h.log.Warnf("heartbeat response encode: %v", err)
		return
	}
	_ = h.t.SendResponse(peer, genpfcp.MessageTypeHeartbeatResponse, 0,
		hdr.SequenceNumber, payload)
}
