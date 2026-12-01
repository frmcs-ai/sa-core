// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_session_modify.go — TS 29.244 §7.5.4 Session Modification.
//
// Holds:
//   - handleSessionModification          — top-level §7.5.4 Request handler.
//   - applyUpdate{PDR,FAR,QER,URR}ToHook — §7.5.4.2/.3/.4/.5 Update IEs.
//   - applyRemove{PDR,FAR,QER,URR}ToHook — §7.5.4.6/.7/.8/.9 Remove IEs.
//   - buildUsageReportForQuery           — §7.5.4.10 Query URR → §7.5.5.2
//     Usage Report IE in the response.
//
// Create-* IEs (legal in §7.5.4 too — rules added after Establishment)
// reuse applyCreate*ToHook from handler_session_establish.go.
package pfcp

import (
	"encoding/binary"
	"net"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"

	"github.com/makemytechnology/mmt-studio-core/nf/upf/internal/logger"
)

const (
	usageTriggerIMMER = uint32(0x800000) // TS 29.244 §8.2.41 octet 5 bit 8
	usageTriggerTERMR = uint32(0x000800) // TS 29.244 §8.2.41 octet 6 bit 4
)

// handleSessionModification implements TS 29.244 §7.5.4.
//
// §7.5.4.1 (verbatim): "The PFCP Session Modification Request
// shall be sent … by the CP function to the UP function to
// modify an existing PFCP session at the UP function."
//
// A rejected modification must leave the existing session unchanged (§6.3.3.3).
func (h *Handler) handleSessionModification(hdr *runtime.Header, payload []byte, peer *net.UDPAddr) {
	defer h.traceHandler("session_modification", peer)()

	var req genpfcp.SessionModificationRequest
	if err := req.Decode(payload); err != nil {
		h.log.Warnf("session modify decode from %s: %v",
			peer, err)
		h.sendSessionDecodeReject(peer, genpfcp.MessageTypeSessionModificationResponse,
			h.responseSEID(hdr.SEID), hdr.SequenceNumber, err)
		return
	}
	qaurr := req.PFCPSMReqFlags != nil && len(req.PFCPSMReqFlags.Value) > 0 &&
		req.PFCPSMReqFlags.Value[0]&0x04 != 0
	// TS 29.244 v19.5.0 §7.5.4.1 NOTE 3: QAURR and Query URR are
	// mutually exclusive encodings of the query set.
	if qaurr && len(req.QueryURR) != 0 {
		h.sendSessionDecodeReject(peer, genpfcp.MessageTypeSessionModificationResponse,
			h.responseSEID(hdr.SEID), hdr.SequenceNumber, runtime.ErrSemanticIncorrect)
		return
	}

	// Look up session by UP-SEID to recover (imsi, pduSessionID)
	// stored at Establish — so Modification logs carry
	// [IMSI:…] and the hook sees the same keys as CreateSession.
	h.mu.Lock()
	sess := h.sessions[hdr.SEID]
	h.mu.Unlock()
	// TS 29.244 §7.5.4.1: a Modification for a UP-SEID the UP function
	// holds no context for must be rejected with Cause #65 (Session
	// context not found) — mirrors handler_session_delete.go. Proceeding
	// with an empty IMSI would drive the hook against a phantom key
	// (Update FAR → silent no-op), letting the SMF believe the DL FAR
	// was flipped BUFF→FORW when it wasn't — the UE downlink is then
	// black-holed with no error surfaced. Reject so the SMF recovers
	// (re-establish) instead.
	if sess == nil {
		h.log.Warnf("PFCP Session Modification for unknown UP-SEID=%#x from %s — sending Cause=#65 (Session context not found)",
			hdr.SEID, peer)
		h.sendSessionReject(peer, genpfcp.MessageTypeSessionModificationResponse,
			hdr.SEID, hdr.SequenceNumber, CauseSessionContextNotFound)
		return
	}
	// Publish Go metadata only after the native transaction commits.
	sess = cloneHandlerSession(sess)
	imsi := sess.IMSI
	pduSessionID := sess.PDUSessionID
	// Wire-level DL bookkeeping for the §7.5.8.2 Downlink Data Report
	// path — NOCP arming / episode reset from the Update FAR IEs
	// (runs regardless of ManagerHook).
	// DL notification bookkeeping is committed with the rule transaction.

	slog := h.log.WithIMSI(imsi)
	slog.Infof("PFCP Session Modification pduSessID=%d UP-SEID=%#x from %s createPDR=%d createFAR=%d createURR=%d createQER=%d updatePDR=%d updateFAR=%d updateURR=%d updateQER=%d removePDR=%d removeFAR=%d removeURR=%d removeQER=%d queryURR=%d (TS 29.244 §7.5.4)",
		pduSessionID, hdr.SEID, peer,
		len(req.CreatePDR), len(req.CreateFAR),
		len(req.CreateURR), len(req.CreateQER),
		len(req.UpdatePDR), len(req.UpdateFAR),
		len(req.UpdateURR), len(req.UpdateQER),
		len(req.RemovePDR), len(req.RemoveFAR),
		len(req.RemoveURR), len(req.RemoveQER),
		len(req.QueryURR))

	// §7.5.4.2 allows Create-* IEs inside a Modification Request for
	// rules added AFTER Establishment. Drive the hook with the same
	// dep-first order as Establishment (FAR/URR/QER then PDR).
	// §7.5.4.3 Update FAR → hook (AN-Release BUFF / Service Request
	// FORW w/ new Outer Header Creation) flows through here too.
	// CH=1 PDIs get UP-allocated F-TEIDs exactly like Establishment;
	// the allocations return in the response's §7.5.5 Created PDR.
	// Capture threshold presence before prepareRuleUpdates fills omitted
	// fields from the saved rule.
	reapplyOnQuery := make(map[uint32]bool, len(req.UpdateURR))
	for i := range req.UpdateURR {
		u := &req.UpdateURR[i]
		reapplyOnQuery[u.URRID.Value] = u.VolumeThreshold != nil || u.TimeThreshold != nil
	}
	beforeAssociations := urrAssociationCounts(sess.pdrRules)
	chTEIDs, chN3IPv4 := h.allocateChooseTEIDs(req.CreatePDR)
	if err := prepareRuleUpdates(sess, &req, chTEIDs, chN3IPv4); err != nil {
		h.log.Warnf("PFCP rule update rejected before mutation: %v", err)
		h.sendSessionReject(peer, genpfcp.MessageTypeSessionModificationResponse, sess.CPSEID, hdr.SequenceNumber, CauseRequestRejected)
		return
	}
	afterAssociations := urrAssociationCounts(sess.pdrRules)
	lastPDRRemoved := make([]uint32, 0)
	for _, urrID := range sess.URRIDs {
		if beforeAssociations[urrID] > 0 && afterAssociations[urrID] == 0 {
			if _, urrStillProvisioned := sess.urrRules[urrID]; urrStillProvisioned {
				lastPDRRemoved = append(lastPDRRemoved, urrID)
			}
		}
	}
	if err := validateCreatedURRs(req.CreateURR); err != nil {
		h.log.Warnf("PFCP Create URR rejected before mutation: %v", err)
		h.sendSessionReject(peer, genpfcp.MessageTypeSessionModificationResponse, sess.CPSEID, hdr.SequenceNumber, CauseRequestRejected)
		return
	}
	if err := validateUpdatedURRs(req.UpdateURR); err != nil {
		h.log.Warnf("PFCP Update URR rejected before mutation: %v", err)
		h.sendSessionReject(peer, genpfcp.MessageTypeSessionModificationResponse, sess.CPSEID, hdr.SequenceNumber, CauseRequestRejected)
		return
	}
	// Preserve which thresholds were actually supplied by the CP before
	// prepareRuleUpdates merges omitted fields from the saved URR. A queried
	// URR with a newly supplied threshold re-applies that threshold; otherwise
	// §5.2.2.3.1 requires subtracting the reported interval.
	queryIDs := queryURRIDs(req.QueryURR, req.PFCPSMReqFlags, sess)
	var usageSnapshots []URRSnapshot
	if h.mgr != nil {
		tx, ok := h.mgr.(ModificationManager)
		if !ok {
			h.sendSessionReject(peer, genpfcp.MessageTypeSessionModificationResponse, sess.CPSEID, hdr.SequenceNumber, CauseRequestRejected)
			return
		}
		hook := &checkedManager{ManagerHook: h.mgr}
		err := tx.ApplySessionModification(imsi, pduSessionID, func() error {
			for i := range req.CreateFAR {
				applyCreateFARToHook(slog, hook, imsi, pduSessionID, &req.CreateFAR[i])
			}
			for i := range req.CreateURR {
				applyCreateURRToHook(slog, hook, imsi, pduSessionID, &req.CreateURR[i], sess)
			}
			for i := range req.CreateQER {
				applyCreateQERToHook(slog, hook, imsi, pduSessionID, &req.CreateQER[i])
			}
			for i := range req.CreatePDR {
				applyCreatePDRToHook(slog, hook, imsi, pduSessionID, &req.CreatePDR[i], sess, chTEIDs[i], chN3IPv4)
			}
			for i := range req.UpdateFAR {
				applyUpdateFARToHook(slog, hook, imsi, pduSessionID, &req.UpdateFAR[i])
			}
			// §7.5.4.2 Update PDR (after Update FAR so a PDR's new FAR
			// reference points at an updated rule). §7.5.4.4 Update URR
			// and §7.5.4.5 Update QER follow.
			for i := range req.UpdatePDR {
				applyUpdatePDRToHook(slog, hook, imsi, pduSessionID, &req.UpdatePDR[i], sess)
			}
			for i := range req.UpdateURR {
				applyUpdateURRToHook(slog, hook, imsi, pduSessionID, &req.UpdateURR[i])
			}
			for i := range req.UpdateQER {
				applyUpdateQERToHook(slog, hook, imsi, pduSessionID, &req.UpdateQER[i])
			}
			for _, urrID := range queryIDs {
				snap, generated, snapErr := hook.SnapshotURR(imsi, pduSessionID, urrID,
					usageTriggerIMMER, false, false, reapplyOnQuery[urrID])
				if snapErr != nil {
					return snapErr
				}
				if generated {
					usageSnapshots = append(usageSnapshots, snap)
				}
			}

			// §7.5.4.6 Remove PDR — remove BEFORE Remove FAR so PDRs that
			// pointed at the soon-removed FAR get torn down first; the
			// classifier's find_far returning NULL on a still-present PDR
			// is a packet drop window we'd rather avoid.
			// §7.5.4.7 Remove FAR / .8 Remove URR / .9 Remove QER follow.
			for i := range req.RemovePDR {
				applyRemovePDRToHook(slog, hook, imsi, pduSessionID, &req.RemovePDR[i], sess)
			}
			for i := range req.RemoveFAR {
				applyRemoveFARToHook(slog, hook, imsi, pduSessionID, &req.RemoveFAR[i])
			}
			// §5.2.2.3.1: removing the last PDR associated with a URR
			// generates a non-null TERMR report, keeps the URR, and resets
			// its measurement interval.
			for _, urrID := range lastPDRRemoved {
				snap, generated, snapErr := hook.SnapshotURR(imsi, pduSessionID, urrID,
					usageTriggerTERMR, false, true, false)
				if snapErr != nil {
					return snapErr
				}
				if generated {
					usageSnapshots = append(usageSnapshots, snap)
				}
			}
			for i := range req.RemoveURR {
				snap, generated, snapErr := applyRemoveURRToHook(slog, hook, imsi, pduSessionID, &req.RemoveURR[i], sess)
				if snapErr != nil {
					return snapErr
				}
				if generated {
					usageSnapshots = append(usageSnapshots, snap)
				}
			}
			for i := range req.RemoveQER {
				applyRemoveQERToHook(slog, hook, imsi, pduSessionID, &req.RemoveQER[i])
			}
			return hook.err
		})
		if err != nil {
			h.log.Warnf("PFCP modification rejected and rolled back: %v", err)
			h.sendSessionReject(peer, genpfcp.MessageTypeSessionModificationResponse, sess.CPSEID, hdr.SequenceNumber, CauseRequestRejected)
			return
		}
	}

	h.trackDLStateFromUpdate(sess, req.UpdateFAR)
	h.mu.Lock()
	h.sessions[sess.UPSEID] = sess
	if sess.IMSI != "" {
		h.byIMSI[imsiPduKey{sess.IMSI, sess.PDUSessionID}] = sess
	}
	h.mu.Unlock()

	// TS 29.244 v19.5.0 §7.5.4.10 Query URR — for each Query URR IE,
	// the UP function returns final-current usage in a §7.5.5.2
	// Usage Report IE inside the §7.5.5 Modification Response. Each
	// Usage Report carries §8.2.71 UR-SEQN, §8.2.41 Usage Report
	// Trigger (IMMER bit 8 set — "immediate report reported on CP
	// function … request"), and §8.2.44 Volume Measurement with all
	// six counters (TOVOL/ULVOL/DLVOL/TONOP/ULNOP/DLNOP) populated.
	//
	// §8.2.50 PFCPSMReq-Flags QAURR (octet 5 bit 3): "the UP function
	// shall return immediate usage report(s) for all the URRs
	// previously provisioned for this PFCP session" — the query set
	// then becomes every URR the session installed.
	usageReports := make([]genpfcp.UsageReportSessionModificationResponse, 0, len(usageSnapshots))
	for _, snap := range usageSnapshots {
		usageReports = append(usageReports, buildUsageReportForQuery(snap, req.QueryURRReference))
		slog.Infof("  UPF Usage Report URR-%d UR-SEQN=%d pduSessID=%d → UL=%d B / %d pkts DL=%d B / %d pkts trigger=%#06x (TS 29.244 §5.2.2.3.1)",
			snap.URRID, snap.URSEQN, pduSessionID, snap.VolUL, snap.PktUL, snap.VolDL, snap.PktDL, snap.Trigger)
	}

	// §7.2.2.4.2 (verbatim): "the destination SEID value shall be set
	// to the SEID received in the F-SEID IE of the request from the
	// corresponding peer". For UPF→SMF responses that's the CP-SEID
	// the SMF allocated and put in §8.2.37 CP-F-SEID at Establishment.
	// We stored it on HandlerSession.CPSEID; fall back to hdr.SEID
	// (UP-SEID echo) only when the session is unknown — same fallback
	// the §7.5.6 Deletion path uses for unknown SEIDs.
	respSEID := hdr.SEID
	if sess != nil {
		respSEID = sess.CPSEID
	}
	resp := &genpfcp.SessionModificationResponse{
		SEID:           respSEID,
		SequenceNumber: hdr.SequenceNumber,
		Cause:          genpfcp.Cause{Value: CauseRequestAccepted},
		UsageReport:    usageReports,
		CreatedPDR:     buildCreatedPDRs(req.CreatePDR, chTEIDs, chN3IPv4),
	}

	// Rel-19 Ethernet PDU sessions — Create PDRs arriving via §7.5.4
	// Modification can carry PDI Ethernet Packet Filters (TSC streams
	// installed by policymod after establishment). Register the
	// destination MACs with the NW-TT (mirrors the establishment
	// path) and report them to the CP (§8.2.98).
	if imsi != "" {
		var newMACs [][6]byte
		for i := range req.CreatePDR {
			pdi := &req.CreatePDR[i].PDI
			for j := range pdi.EthernetPacketFilter {
				for _, mac := range pdi.EthernetPacketFilter[j].MACAddress {
					v := mac.Value
					if len(v) >= 7 && v[0]&0x03 != 0 {
						var m [6]byte
						copy(m[:], v[1:7])
						h.nwtt.RegisterDetectedMAC(imsi, pduSessionID, m)
						newMACs = append(newMACs, m)
					}
				}
			}
		}
		if len(newMACs) > 0 {
			h.reportDetectedMACs(imsi, pduSessionID, newMACs)
		}
	}

	// Rel-19 TSC — §7.5.4.18 TSC Management Information (IE 199):
	// terminate PMIC (NW-TT port management, TS 24.539 §6.2) and UMIC
	// (user plane node management, §6.3) at this anchor's NW-TT and
	// answer via §7.5.5.3 (IE 200) in the same response.
	for i := range req.TSCManagementInformation {
		tmi := &req.TSCManagementInformation[i]
		var reply genpfcp.TSCManagementInformationSMResp
		replied := false
		if tmi.PortManagementInformationContainer != nil {
			var port uint16
			if tmi.NWTTPortNumber != nil && len(tmi.NWTTPortNumber.Value) >= 4 {
				port = uint16(tmi.NWTTPortNumber.Value[2])<<8 | uint16(tmi.NWTTPortNumber.Value[3])
			}
			if out := h.nwtt.HandlePMIC(port, tmi.PortManagementInformationContainer.Value); out != nil {
				reply.PortManagementInformationContainer = &genpfcp.PortManagementInformationContainer{Value: out}
				if tmi.NWTTPortNumber != nil {
					reply.NWTTPortNumber = tmi.NWTTPortNumber
				}
				replied = true
			}
		}
		if tmi.UserPlaneNodeManagementInformationContainer != nil {
			if out := h.nwtt.HandleUMIC(tmi.UserPlaneNodeManagementInformationContainer.Value); out != nil {
				reply.UserPlaneNodeManagementInformationContainer = &genpfcp.UserPlaneNodeManagementInformationContainer{Value: out}
				replied = true
			}
		}
		if replied {
			resp.TSCManagementInformation = append(resp.TSCManagementInformation, reply)
		}
	}

	out, err := stripHeader(resp)
	if err != nil {
		h.log.Warnf("session modify response encode: %v", err)
		return
	}
	_ = h.t.SendResponse(peer, genpfcp.MessageTypeSessionModificationResponse,
		respSEID, hdr.SequenceNumber, out)
}

// applyUpdateFARToHook decodes §7.5.4.3 Update FAR and dispatches
// either hook.UpdateFAR (activation/FORW with new Outer Header) or
// hook.DeactivateDLFAR (BUFF, no new tunnel). Apply Action bit
// semantics per §8.2.26.
func applyUpdateFARToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, uf *genpfcp.UpdateFAR) {
	farID := uf.FARID.Value

	// Deactivate path: BUFF set and no new UpdateForwardingParameters
	// → TS 23.502 §4.2.6 AN-Release.
	if uf.ApplyAction != nil && uf.ApplyAction.BUFF == 1 && uf.UpdateForwardingParameters == nil {
		if err := hook.DeactivateDLFAR(imsi, pduSessionID, farID); err != nil {
			log.Warnf("hook.DeactivateDLFAR pduSessID=%d farID=%d: %v",
				pduSessionID, farID, err)
			return
		}
		log.Infof("  UPF deactivated DL FAR-%d (Apply Action=BUFF) pduSessID=%d",
			farID, pduSessionID)
		return
	}

	// Activation / reactivation path: FORW (possibly) + new Outer
	// Header Creation with gNB TEID + peer IP. TS 23.502 §4.2.3.2.
	var teid, peerAddr uint32
	var peerPort uint16
	if ufp := uf.UpdateForwardingParameters; ufp != nil {
		if ufp.OuterHeaderCreation != nil {
			teid, peerAddr = readOHCGTPUv4(ufp.OuterHeaderCreation)
			if teid != 0 || peerAddr != 0 {
				peerPort = 2152
			}
		}
	}
	if err := hook.UpdateFAR(imsi, pduSessionID, farID, teid, peerAddr, peerPort); err != nil {
		log.Warnf("hook.UpdateFAR pduSessID=%d farID=%d: %v",
			pduSessionID, farID, err)
		return
	}
	log.Infof("  UPF updated FAR-%d pduSessID=%d teid=%#x peer=%#x",
		farID, pduSessionID, teid, peerAddr)
}

// applyUpdatePDRToHook implements TS 29.244 v19.5.0 §7.5.4.2.
//
// §7.5.4.2: the Update PDR IE "shall identify the PDR among all the
// PDRs configured for that PFCP session" via the mandatory PDR ID;
// every other field is conditional ("shall be present if it needs to
// be changed"). The PDI sub-IE, if present, "shall replace the PDI
// previously stored in the UP function for this PDR".
//
// prepareRuleUpdates has merged omitted fields with the installed rule.
// This helper passes the resulting complete supported field set to C.
//
// PDI rebinding: when the new PDI carries a different F-TEID or
// UE-IP than the previously-tracked PDRKey, native transaction support
// currently rejects the rebind and restores the prior session. A future
// transactional hash-map implementation is required to support that case.
func applyUpdatePDRToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, up *genpfcp.UpdatePDR,
	sess *HandlerSession) {
	pdrID := up.PDRID.Value

	var precedence uint32
	if up.Precedence != nil {
		precedence = up.Precedence.Value
	}
	var farID, qerID, urrID uint32
	if up.FARID != nil {
		farID = up.FARID.Value
	}
	if len(up.QERID) > 0 {
		qerID = up.QERID[0].Value
	}
	if len(up.URRID) > 0 {
		urrID = up.URRID[0].Value
	}

	// PDI replacement (§7.5.4.2: "this IE shall replace the PDI
	// previously stored ... for this PDR"). Only fields present
	// in the new PDI are carried; the rest fall to zero.
	var pdiSource, qfi uint8
	var sdf string
	var ueIPv4, teid, n3IPv4 uint32
	if up.PDI != nil {
		pdiSource = up.PDI.SourceInterface.Value
		if len(up.PDI.QFI) > 0 {
			qfi = up.PDI.QFI[0].Value
		}
		// Every §8.2.5 Flow Description, newline-joined (multi-SDF —
		// same treatment as applyCreatePDRToHook).
		sdf = joinSDFDescriptions(up.PDI.SDFFilter)
		for _, ue := range up.PDI.UEIPAddress {
			if v4 := ue.IPv4.To4(); v4 != nil {
				ueIPv4 = uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
				break
			}
		}
		if up.PDI.FTEID != nil && !up.PDI.FTEID.CH {
			teid = up.PDI.FTEID.TEID
			if v4 := up.PDI.FTEID.IPv4; v4 != nil {
				if v4 := v4.To4(); v4 != nil {
					n3IPv4 = uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
				}
			}
		}
	}

	if err := hook.UpdatePDR(imsi, pduSessionID, pdrID, precedence,
		pdiSource, qfi, farID, qerID, urrID, sdf,
		ueIPv4, teid, n3IPv4); err != nil {
		log.Warnf("hook.UpdatePDR pdrID=%d: %v", pdrID, err)
		return
	}

	// PDI rebind: if the F-TEID / UE-IP changed, unregister the old
	// reverse-map keys and register the new ones so the dataplane
	// hash tables track the current PDI exactly. Same code path as
	// applyRemovePDRToHook + applyCreatePDRToHook combined.
	if sess != nil {
		old := sess.PDRKeys[pdrID]
		var newKey PDRReverseKey
		if up.PDI != nil {
			if old.TEID != teid {
				if old.TEID != 0 {
					_ = hook.UnregisterTEID(old.TEID)
				}
				if teid != 0 {
					if err := hook.RegisterTEID(teid, imsi, pduSessionID,
						teidDirection(pdiSource)); err == nil {
						newKey.TEID = teid
					}
				}
			} else {
				newKey.TEID = old.TEID
			}
			if old.UEIP != ueIPv4 {
				if old.UEIP != 0 {
					_ = hook.UnregisterUEIP(old.UEIP)
				}
				if ueIPv4 != 0 {
					if err := hook.RegisterUEIP(ueIPv4, imsi, pduSessionID); err == nil {
						newKey.UEIP = ueIPv4
					}
				}
			} else {
				newKey.UEIP = old.UEIP
			}
		} else {
			// No PDI in the Update — keep prior reverse-map keys.
			newKey = old
		}
		sess.PDRKeys[pdrID] = newKey
	}

	log.Infof("  UPF updated PDR-%d pduSessID=%d (TS 29.244 §7.5.4.2)",
		pdrID, pduSessionID)
}

// applyUpdateURRToHook implements TS 29.244 v19.5.0 §7.5.4.4.
//
// §7.5.4.4: the Update URR IE carries Measurement Method, Reporting
// Triggers, Volume Threshold, Time Threshold etc. as conditional
// fields ("shall be present if ... needs to be modified"). The caller merges
// omitted configuration and the native updater preserves usage counters.
func applyUpdateURRToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, uu *genpfcp.UpdateURR) {
	urrID := uu.URRID.Value
	var measMethod uint8
	var reportTrigger uint32
	var volUL, volDL uint64
	var measurementPeriod, timeSec uint32
	if uu.MeasurementMethod != nil {
		measMethod = (uu.MeasurementMethod.EVENT&1)<<2 |
			(uu.MeasurementMethod.VOLUM&1)<<1 |
			(uu.MeasurementMethod.DURAT & 1)
	}
	if uu.ReportingTriggers != nil {
		reportTrigger = uu.ReportingTriggers.Flags
	}
	if uu.MeasurementPeriod != nil {
		measurementPeriod = uu.MeasurementPeriod.Value
	}
	if uu.VolumeThreshold != nil {
		if uu.VolumeThreshold.UplinkVolume != nil {
			volUL = *uu.VolumeThreshold.UplinkVolume
		}
		if uu.VolumeThreshold.DownlinkVolume != nil {
			volDL = *uu.VolumeThreshold.DownlinkVolume
		}
	}
	if uu.TimeThreshold != nil {
		timeSec = uu.TimeThreshold.Seconds
	}
	if err := hook.UpdateURR(imsi, pduSessionID, urrID,
		measMethod, reportTrigger, measurementPeriod, volUL, volDL, timeSec); err != nil {
		log.Warnf("hook.UpdateURR urrID=%d: %v", urrID, err)
		return
	}
	log.Infof("  UPF updated URR-%d pduSessID=%d measMethod=%#x trigger=%#06x measurementPeriod=%ds volThresh=%d/%d timeThresh=%ds (TS 29.244 §7.5.4.4)",
		urrID, pduSessionID, measMethod, reportTrigger,
		measurementPeriod, volUL, volDL, timeSec)
}

// applyUpdateQERToHook implements TS 29.244 v19.5.0 §7.5.4.5.
//
// §7.5.4.5: the Update QER IE carries QFI, Gate Status, MBR, GBR
// etc. as conditional fields. Today's dataplane wholesale-replaces;
// the rte_meter token bucket is reconfigured fresh.
func applyUpdateQERToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, uq *genpfcp.UpdateQER) {
	qerID := uq.QERID.Value
	var qfi uint8
	var gateUL, gateDL uint8
	var mbrUL, mbrDL, gbrUL, gbrDL uint64
	if uq.QFI != nil {
		qfi = uq.QFI.Value
	}
	if uq.GateStatus != nil {
		gateUL = uq.GateStatus.ULGate
		gateDL = uq.GateStatus.DLGate
	}
	if uq.MBR != nil {
		mbrUL, mbrDL = uq.MBR.UL, uq.MBR.DL
	}
	if uq.GBR != nil {
		gbrUL, gbrDL = uq.GBR.UL, uq.GBR.DL
	}
	if err := hook.UpdateQER(imsi, pduSessionID, qerID, qfi,
		gateUL, gateDL, mbrUL, mbrDL, gbrUL, gbrDL); err != nil {
		log.Warnf("hook.UpdateQER qerID=%d: %v", qerID, err)
		return
	}
	// A modified session-level QER (Session-AMBR change, §7.5.4.5)
	// reprograms the per-session AMBR meter too — the coverage of the
	// dedicated non-GBR flows tracks the session QER's MBR.
	applySessionAMBRFromQER(log, hook, imsi, pduSessionID, qerID, qfi, mbrUL, mbrDL)
	log.Infof("  UPF updated QER-%d pduSessID=%d QFI=%d gateUL=%d gateDL=%d MBR=%d/%d GBR=%d/%d (kbps) (TS 29.244 §7.5.4.5)",
		qerID, pduSessionID, qfi, gateUL, gateDL,
		mbrUL, mbrDL, gbrUL, gbrDL)
}

// applyRemovePDRToHook implements TS 29.244 v19.5.0 §7.5.4.6.
//
// §7.5.4.6: the Remove PDR IE "shall identify the PDR to be deleted"
// by its mandatory PDR ID IE. Order on the wire: spec is silent;
// caller already orders Remove PDR before Remove FAR/QER/URR so a
// removed-PDR doesn't briefly point to a soon-removed FAR.
//
// This function:
//  1. Looks up the PDR's tracked (TEID, UE-IP) reverse-map keys
//     and unregisters them via hook.UnregisterTEID/UnregisterUEIP
//     so the dataplane teid_hash / ueip_hash slots are released
//     (otherwise they leak until §7.5.6 Session Deletion).
//  2. Calls hook.RemovePDR which flips the C side's pdr->active=false.
//  3. Drops the PDR from sess.PDRKeys so later Remove or §7.5.6
//     sweep doesn't double-unregister.
func applyRemovePDRToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, rp *genpfcp.RemovePDR,
	sess *HandlerSession) {
	pdrID := rp.PDRID.Value

	if sess != nil {
		if k, ok := sess.PDRKeys[pdrID]; ok {
			if k.TEID != 0 {
				if err := hook.UnregisterTEID(k.TEID); err != nil {
					log.Warnf("hook.UnregisterTEID teid=0x%08X pdrID=%d: %v",
						k.TEID, pdrID, err)
				}
			}
			if k.UEIP != 0 {
				if err := hook.UnregisterUEIP(k.UEIP); err != nil {
					log.Warnf("hook.UnregisterUEIP ueIPv4=0x%08X pdrID=%d: %v",
						k.UEIP, pdrID, err)
				}
			}
			delete(sess.PDRKeys, pdrID)
		}
	}

	if err := hook.RemovePDR(imsi, pduSessionID, pdrID); err != nil {
		log.Warnf("hook.RemovePDR pdrID=%d pduSessID=%d: %v",
			pdrID, pduSessionID, err)
		return
	}
	log.Infof("  UPF removed PDR-%d pduSessID=%d (TS 29.244 §7.5.4.6)",
		pdrID, pduSessionID)
}

// applyRemoveFARToHook implements TS 29.244 v19.5.0 §7.5.4.7.
//
// §7.5.4.7: the Remove FAR IE "shall identify the FAR to be deleted"
// by its mandatory FAR ID IE. The dataplane's classifier returns
// action=0 (drop) for any still-present PDR that referenced this
// FAR — fail-closed posture for orphan PDRs the SMF didn't remove
// first.
func applyRemoveFARToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, rf *genpfcp.RemoveFAR) {
	farID := rf.FARID.Value
	if err := hook.RemoveFAR(imsi, pduSessionID, farID); err != nil {
		log.Warnf("hook.RemoveFAR farID=%d pduSessID=%d: %v",
			farID, pduSessionID, err)
		return
	}
	log.Infof("  UPF removed FAR-%d pduSessID=%d (TS 29.244 §7.5.4.7)",
		farID, pduSessionID)
}

// applyRemoveQERToHook implements TS 29.244 v19.5.0 §7.5.4.9.
//
// §7.5.4.9: the Remove QER IE "shall identify the QER to be deleted"
// by its mandatory QER ID IE. PDRs that referenced this QER will
// see find_qer()=NULL on subsequent packets — no Gate Status / no
// MBR enforcement at the per-flow level. Session-AMBR / UE-AMBR
// metering is unaffected.
func applyRemoveQERToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, rq *genpfcp.RemoveQER) {
	qerID := rq.QERID.Value
	if err := hook.RemoveQER(imsi, pduSessionID, qerID); err != nil {
		log.Warnf("hook.RemoveQER qerID=%d pduSessID=%d: %v",
			qerID, pduSessionID, err)
		return
	}
	log.Infof("  UPF removed QER-%d pduSessID=%d (TS 29.244 §7.5.4.9)",
		qerID, pduSessionID)
}

// applyRemoveURRToHook implements TS 29.244 v19.5.0 §7.5.4.8.
//
// §7.5.4.8 identifies the URR by its mandatory URR ID. Before the
// native slot is deactivated, §5.2.2.3.1 requires the UP function to stop
// measurement, atomically close the interval, and include a non-null TERMR
// Usage Report in this response (or an additional Session Report Request).
//
// Drops the URR from sess.URRIDs so the §7.5.6 deletion final-stats
// log doesn't try to read counters from a now-inactive slot.
func applyRemoveURRToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, ru *genpfcp.RemoveURR,
	sess *HandlerSession) (URRSnapshot, bool, error) {
	urrID := ru.URRID.Value
	snap, generated, err := hook.SnapshotURR(imsi, pduSessionID, urrID,
		usageTriggerTERMR, true, true, false)
	if err != nil {
		log.Warnf("hook.SnapshotURR(remove) urrID=%d pduSessID=%d: %v",
			urrID, pduSessionID, err)
		return URRSnapshot{}, false, err
	}
	if sess != nil {
		for i, id := range sess.URRIDs {
			if id == urrID {
				sess.URRIDs = append(sess.URRIDs[:i], sess.URRIDs[i+1:]...)
				break
			}
		}
	}
	log.Infof("  UPF removed URR-%d pduSessID=%d (TS 29.244 §7.5.4.8)",
		urrID, pduSessionID)
	return snap, generated, nil
}

func queryURRIDs(query []genpfcp.QueryURR, flags *genpfcp.PFCPSMReqFlags, sess *HandlerSession) []uint32 {
	ids := make([]uint32, 0, len(query))
	seen := make(map[uint32]struct{}, len(query))
	for i := range query {
		id := query[i].URRID.Value
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if flags == nil || len(flags.Value) == 0 || flags.Value[0]&0x04 == 0 || sess == nil {
		return ids
	}
	for _, id := range sess.URRIDs {
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids
}

func urrAssociationCounts(pdrs map[uint16]genpfcp.UpdatePDR) map[uint32]int {
	counts := make(map[uint32]int)
	for _, pdr := range pdrs {
		seen := make(map[uint32]struct{}, len(pdr.URRID))
		for _, urr := range pdr.URRID {
			if _, duplicate := seen[urr.Value]; duplicate {
				continue
			}
			seen[urr.Value] = struct{}{}
			counts[urr.Value]++
		}
	}
	return counts
}

// buildUsageReportForQuery composes a §7.5.5.2 Usage Report IE for a
// §7.5.4.10 Query URR response, with TS 29.244 v19.5.0 §8.2.41 Usage
// Report Trigger = IMMER (bit 8 = 0x80, "immediate report reported on
// CP function ... request") and §8.2.44 Volume Measurement carrying
// all six counters (TOVOL/ULVOL/DLVOL/TONOP/ULNOP/DLNOP). Total
// volume / total packets are derived as UL+DL.
//
// VolumeMeasurement is a generic []byte payload in the generated
// codec — encode the §8.2.44 layout explicitly:
//
//	Octet 5: flags  TOVOL ULVOL DLVOL TONOP ULNOP DLNOP (bits 1..6)
//	Octets 6-13:  Total Volume     (TOVOL=1)
//	Octets 14-21: Uplink Volume    (ULVOL=1)
//	Octets 22-29: Downlink Volume  (DLVOL=1)
//	Octets 30-37: Total Packets    (TONOP=1)
//	Octets 38-45: Uplink Packets   (ULNOP=1)
//	Octets 46-53: Downlink Packets (DLNOP=1)
func buildUsageReportForQuery(s URRSnapshot, queryRef *genpfcp.QueryURRReference) genpfcp.UsageReportSessionModificationResponse {
	const (
		flagTOVOL = 1 << 0
		flagULVOL = 1 << 1
		flagDLVOL = 1 << 2
		flagTONOP = 1 << 3
		flagULNOP = 1 << 4
		flagDLNOP = 1 << 5
	)
	vm := make([]byte, 1+8*6)
	vm[0] = flagTOVOL | flagULVOL | flagDLVOL | flagTONOP | flagULNOP | flagDLNOP
	put := func(off int, v uint64) {
		vm[off+0] = byte(v >> 56)
		vm[off+1] = byte(v >> 48)
		vm[off+2] = byte(v >> 40)
		vm[off+3] = byte(v >> 32)
		vm[off+4] = byte(v >> 24)
		vm[off+5] = byte(v >> 16)
		vm[off+6] = byte(v >> 8)
		vm[off+7] = byte(v)
	}
	put(1, s.VolUL+s.VolDL) // Total Volume
	put(9, s.VolUL)         // Uplink Volume
	put(17, s.VolDL)        // Downlink Volume
	put(25, s.PktUL+s.PktDL)
	put(33, s.PktUL)
	put(41, s.PktDL)

	urSeqN := make([]byte, 4)
	binary.BigEndian.PutUint32(urSeqN, s.URSEQN)
	start := make([]byte, 4)
	end := make([]byte, 4)
	const ntpUnixEpochOffset = uint32(2208988800) // TS 29.244 §8.2.74/.75 use NTP seconds
	binary.BigEndian.PutUint32(start, s.StartUnixSec+ntpUnixEpochOffset)
	binary.BigEndian.PutUint32(end, s.EndUnixSec+ntpUnixEpochOffset)
	out := genpfcp.UsageReportSessionModificationResponse{
		URRID:              genpfcp.URRID{Value: s.URRID},
		URSEQN:             genpfcp.URSEQN{Value: urSeqN},
		UsageReportTrigger: genpfcp.UsageReportTrigger{Flags: s.Trigger},
		StartTime:          &genpfcp.StartTime{Value: start},
		EndTime:            &genpfcp.EndTime{Value: end},
	}
	if s.MeasurementMethod&0x02 != 0 {
		out.VolumeMeasurement = &genpfcp.VolumeMeasurement{Value: vm}
	}
	if s.MeasurementMethod&0x01 != 0 {
		out.DurationMeasurement = &genpfcp.DurationMeasurement{Value: s.DurationSec}
	}
	if queryRef != nil && s.Trigger&usageTriggerIMMER != 0 {
		out.QueryURRReference = &genpfcp.QueryURRReference{Value: append([]byte(nil), queryRef.Value...)}
	}
	return out
}

// buildUsageReportForDeletion renders the §7.5.7.2 Usage Report IE in
// a Session Deletion Response: same §8.2.44 Volume Measurement shape
// as the query path, with the §8.2.41 TERMR trigger (octet 6 bit 4 —
// "usage report … due to the termination of the PFCP session").
func buildUsageReportForDeletion(s URRSnapshot) genpfcp.UsageReportSessionDeletionResponse {
	q := buildUsageReportForQuery(s, nil)
	return genpfcp.UsageReportSessionDeletionResponse{
		URRID:               q.URRID,
		URSEQN:              q.URSEQN,
		UsageReportTrigger:  q.UsageReportTrigger,
		StartTime:           q.StartTime,
		EndTime:             q.EndTime,
		VolumeMeasurement:   q.VolumeMeasurement,
		DurationMeasurement: q.DurationMeasurement,
	}
}
