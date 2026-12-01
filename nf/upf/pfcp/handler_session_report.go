// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_session_report.go — TS 29.244 §7.5.8 PFCP Session Report
// Request, UP-initiated: the Downlink Data Report (§7.5.8.2) that
// turns a buffered first DL packet into the SMF-side paging trigger
// (TS 23.502 §4.2.3.3 step 2a).
//
// Detection lives in the C dataplane's socket/TUN path
// (dataplane/src/upf_pkt_io.c: a DL packet hitting a FAR in BUFF
// state is copied into the per-session dl_buf and, on the buffer's
// 0→1 transition, a DLDR record is enqueued on the §7.5.8 report
// ring). The Go consumer (nf/upf/report.go) drains the ring and — via
// nf/upf.WireDLDRForwarding — lands here, where the wire-level
// Session Report Request is built and sent to the CP function.
//
// NOCP gating happens HERE, not in the C dataplane: the dataplane's
// FAR action byte only models FORW/BUFF/DROP, so it enqueues a DLDR
// for every buffering episode — including the establishment-phase
// buffering (FAR = BUFF without NOCP, gNB tunnel not yet known),
// where no report is due. The Handler tracks the NOCP bit from the
// FAR create/update decode and drops unarmed reports.
package pfcp

import (
	"encoding/binary"
	"fmt"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
)

const ntpUnixEpochOffset = uint64(2_208_988_800) // RFC 5905 §6

func encodeNTPSeconds(unixSeconds uint32) []byte {
	b := make([]byte, 4)
	// TS 29.244 v19.5.0 §8.2.52/.53 use the first four octets of
	// the RFC 5905 timestamp. The uint32 conversion supplies the era
	// wrap defined by that section rather than saturating at 2036.
	binary.BigEndian.PutUint32(b, uint32(uint64(unixSeconds)+ntpUnixEpochOffset))
	return b
}

func encodeUsageVolume(volUL, volDL uint64) []byte {
	// §8.2.44: TOVOL, ULVOL and DLVOL followed by their uint64
	// counters. Packet counts are absent because this UPF does not
	// advertise/receive an MNOP request for this URR.
	value := make([]byte, 1+3*8)
	value[0] = 0x07
	binary.BigEndian.PutUint64(value[1:9], volUL+volDL)
	binary.BigEndian.PutUint64(value[9:17], volUL)
	binary.BigEndian.PutUint64(value[17:25], volDL)
	return value
}

// trackDLStateFromCreate records the session's DL PDR ID and the
// initial NOCP arming from the §7.5.2 Create PDR / Create FAR IEs.
// Wire-level bookkeeping — runs regardless of a ManagerHook being
// wired. Caller must NOT hold h.mu.
func (h *Handler) trackDLStateFromCreate(sess *HandlerSession,
	pdrs []genpfcp.CreatePDR, fars []genpfcp.CreateFAR) {
	if sess == nil {
		return
	}
	var dlPDR uint16
	var dlFAR uint32
	for i := range pdrs {
		// §8.2.10 Source Interface: 1 = Core — the downlink PDR.
		if pdrs[i].PDI.SourceInterface.Value == 1 {
			dlPDR = pdrs[i].PDRID.Value
			if pdrs[i].FARID != nil {
				dlFAR = pdrs[i].FARID.Value
			}
			break
		}
	}
	armed := false
	for i := range fars {
		if dlFAR != 0 && fars[i].FARID.Value != dlFAR {
			continue
		}
		if fars[i].ApplyAction.BUFF == 1 && fars[i].ApplyAction.NOCP == 1 {
			armed = true
		}
	}
	h.mu.Lock()
	sess.DLPDRID = dlPDR
	sess.dlNotifyArmed = armed
	sess.dldrSent = false
	h.mu.Unlock()
}

// trackDLStateFromUpdate folds §7.5.4.3 Update FAR IEs into the
// session's NOCP arming (§8.2.26):
//
//   - BUFF+NOCP without new forwarding parameters — AN Release
//     deactivation: arm the notification and open a fresh episode.
//   - BUFF without NOCP — buffering without notification: disarm.
//   - FORW — (re-)activation: disarm and reset the episode gate (the
//     dataplane flushes its buffer on BUFF→FORW).
//
// Caller must NOT hold h.mu.
func (h *Handler) trackDLStateFromUpdate(sess *HandlerSession, fars []genpfcp.UpdateFAR) {
	if sess == nil || len(fars) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range fars {
		aa := fars[i].ApplyAction
		if aa == nil {
			continue
		}
		switch {
		case aa.BUFF == 1 && fars[i].UpdateForwardingParameters == nil:
			sess.dlNotifyArmed = aa.NOCP == 1
			sess.dldrSent = false
		case aa.FORW == 1:
			sess.dlNotifyArmed = false
			sess.dldrSent = false
		}
	}
}

// ReportDownlinkData sends a PFCP Session Report Request carrying a
// Downlink Data Report (TS 29.244 §7.5.8.2: "The DLDR flag ... shall
// be set to 1" in the §8.2.21 Report Type; the Downlink Data Report
// grouped IE carries the PDR ID of the DL PDR the packet matched) to
// the CP function that owns the session. Called by the §7.5.8 report
// consumer with the (imsi, pduSessionID) tuple the C dataplane
// produced; qfi/dscp arrive with the DLDR record but are not encoded
// today (the optional Downlink Data Service Information IE is a
// deferred slice).
//
// Gating:
//   - session unknown → dropped (report raced a deletion);
//   - NOCP not armed → dropped (establishment-phase buffering — the
//     CP asked for BUFF only, §8.2.26);
//   - already reported this episode → dropped (once per buffering
//     episode; the gate resets when the FAR returns to FORW).
func (h *Handler) ReportDownlinkData(imsi string, pduSessionID uint8, qfi, dscp uint8) error {
	_ = qfi
	_ = dscp
	h.mu.Lock()
	sess := h.byIMSI[imsiPduKey{imsi, pduSessionID}]
	if sess == nil {
		h.mu.Unlock()
		h.log.WithIMSI(imsi).Debugf("§7.5.8.2 DLDR for unknown session pduSessID=%d — dropped", pduSessionID)
		return nil
	}
	if !sess.dlNotifyArmed {
		h.mu.Unlock()
		h.log.WithIMSI(imsi).Debugf("§7.5.8.2 DLDR pduSessID=%d but NOCP not armed (§8.2.26) — dropped", pduSessionID)
		return nil
	}
	if sess.dldrSent {
		h.mu.Unlock()
		h.log.WithIMSI(imsi).Debugf("§7.5.8.2 DLDR pduSessID=%d already reported this episode — dropped", pduSessionID)
		return nil
	}
	// Claim the episode BEFORE the blocking send so a concurrent
	// duplicate can't double-report; a failed send re-opens the gate.
	sess.dldrSent = true
	cpSEID, peer, dlPDR := sess.CPSEID, sess.Peer, sess.DLPDRID
	h.mu.Unlock()

	req := &genpfcp.SessionReportRequest{
		SEID:       cpSEID, // §7.2.2.4.2 — address the CP by its F-SEID
		ReportType: genpfcp.ReportType{DLDR: 1},
		DownlinkDataReport: &genpfcp.DownlinkDataReport{
			PDRID: []genpfcp.PacketDetectionRuleID{{Value: dlPDR}},
		},
	}
	payload, err := stripHeader(req)
	if err != nil {
		h.reopenDLDREpisode(sess)
		return fmt.Errorf("§7.5.8.2 DLDR encode: %w", err)
	}
	respBytes, err := h.t.SendRequest(peer, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionReportRequest,
		SEID:    cpSEID,
		IEs:     payload,
	})
	if err != nil {
		h.reopenDLDREpisode(sess)
		return fmt.Errorf("§7.5.8.2 DLDR send: %w", err)
	}
	var resp genpfcp.SessionReportResponse
	if err := resp.Decode(respBytes); err != nil {
		return fmt.Errorf("§7.5.8 Session Report Response decode: %w", err)
	}
	if resp.Cause.Value != CauseRequestAccepted {
		h.log.WithIMSI(imsi).Warnf("§7.5.8 Session Report rejected: cause=%d", resp.Cause.Value)
		return nil
	}
	h.log.WithIMSI(imsi).Infof("§7.5.8.2 Downlink Data Report sent: pduSessID=%d pdrID=%d CP-SEID=%#x",
		pduSessionID, dlPDR, cpSEID)
	return nil
}

// ReportUsage sends the dataplane's atomic URR snapshot as a PFCP Session
// Report Request Usage Report (TS 29.244 v19.5.0 §7.5.8.3). The caller
// supplies the exact three-octet §8.2.41 trigger and monotonically
// increasing per-URR sequence number generated where the counters reset.
func (h *Handler) ReportUsage(imsi string, pduSessionID uint8,
	urrID, trigger, urSeqN uint32, measurementMethod uint8,
	volUL, volDL uint64, durationSec, startUnixSec, endUnixSec uint32) error {
	if trigger == 0 || trigger > 0xFFFFFF {
		return fmt.Errorf("§8.2.41 invalid Usage Report Trigger %#x", trigger)
	}
	if measurementMethod == 0 || measurementMethod&^uint8(0x03) != 0 {
		return fmt.Errorf("§8.2.40 unsupported Measurement Method %#x", measurementMethod)
	}
	if startUnixSec == 0 || endUnixSec < startUnixSec {
		return fmt.Errorf("§7.5.8.3 invalid measurement interval %d..%d", startUnixSec, endUnixSec)
	}

	h.mu.Lock()
	sess := h.byIMSI[imsiPduKey{imsi, pduSessionID}]
	h.mu.Unlock()
	if sess == nil {
		h.log.WithIMSI(imsi).Debugf("§7.5.8.3 Usage Report for unknown session pduSessID=%d — dropped", pduSessionID)
		return nil
	}

	seq := make([]byte, 4)
	binary.BigEndian.PutUint32(seq, urSeqN)
	usage := genpfcp.UsageReportSessionReportRequest{
		URRID:              genpfcp.URRID{Value: urrID},
		URSEQN:             genpfcp.URSEQN{Value: seq},
		UsageReportTrigger: genpfcp.UsageReportTrigger{Flags: trigger},
		StartTime:          &genpfcp.StartTime{Value: encodeNTPSeconds(startUnixSec)},
		EndTime:            &genpfcp.EndTime{Value: encodeNTPSeconds(endUnixSec)},
	}
	if measurementMethod&0x02 != 0 {
		usage.VolumeMeasurement = &genpfcp.VolumeMeasurement{Value: encodeUsageVolume(volUL, volDL)}
	}
	if measurementMethod&0x01 != 0 {
		usage.DurationMeasurement = &genpfcp.DurationMeasurement{Value: durationSec}
	}

	req := &genpfcp.SessionReportRequest{
		SEID:        sess.CPSEID,
		ReportType:  genpfcp.ReportType{USAR: 1},
		UsageReport: []genpfcp.UsageReportSessionReportRequest{usage},
	}
	payload, err := stripHeader(req)
	if err != nil {
		return fmt.Errorf("§7.5.8.3 Usage Report encode: %w", err)
	}
	respBytes, err := h.t.SendRequest(sess.Peer, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionReportRequest,
		SEID:    sess.CPSEID,
		IEs:     payload,
	})
	if err != nil {
		return fmt.Errorf("§7.5.8.3 Usage Report send: %w", err)
	}
	var resp genpfcp.SessionReportResponse
	if err := resp.Decode(respBytes); err != nil {
		return fmt.Errorf("§7.5.9 Session Report Response decode: %w", err)
	}
	if resp.Cause.Value != CauseRequestAccepted {
		h.log.WithIMSI(imsi).Warnf("§7.5.8.3 Usage Report rejected: cause=%d urrID=%d urSeqN=%d",
			resp.Cause.Value, urrID, urSeqN)
		return nil
	}
	h.log.WithIMSI(imsi).Infof("§7.5.8.3 Usage Report sent: pduSessID=%d urrID=%d urSeqN=%d trigger=%#06x UL=%d DL=%d",
		pduSessionID, urrID, urSeqN, trigger, volUL, volDL)
	return nil
}

// reopenDLDREpisode clears the once-per-episode gate after a failed
// send so the next buffered packet's report (or a retried drain) can
// try again — losing the paging trigger permanently is worse than a
// duplicate the SMF already tolerates.
func (h *Handler) reopenDLDREpisode(sess *HandlerSession) {
	h.mu.Lock()
	sess.dldrSent = false
	h.mu.Unlock()
}
