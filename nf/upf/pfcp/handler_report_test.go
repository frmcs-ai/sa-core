// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_report_test.go — wire-level tests for the UP-initiated
// §7.5.8 Downlink Data Report path: NOCP arming from the FAR
// create/update decode (TS 29.244 §8.2.26), once-per-buffering-episode
// emission, and the episode reset when the FAR returns to FORW.
package pfcp

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// cpReportSink captures Session Report Requests at the CP transport
// and answers each with an accepted Session Report Response.
type cpReportSink struct {
	mu   sync.Mutex
	got  []*genpfcp.SessionReportRequest
	notC chan struct{}
}

func TestUsageReport_Rel19WireFields(t *testing.T) {
	r := newRig(t)
	sink := newCPReportSink(r.cp)
	const imsi = "imsi-001010000000203"
	const cpSEID = 0x2003
	r.establishWithDL(t, imsi, cpSEID)

	const (
		trigger = uint32(0x070000) // PERIO | VOLTH | TIMTH, §8.2.41 octet 5
		urrID   = uint32(17)
		urSeqN  = uint32(3)
		start   = uint32(1_700_000_000)
		end     = start + 9
	)
	if err := r.h.ReportUsage(imsi, 5, urrID, trigger, urSeqN, 0x03,
		1200, 3400, 9, start, end); err != nil {
		t.Fatalf("ReportUsage: %v", err)
	}
	req := sink.wait(t)
	if req.SEID != cpSEID || req.ReportType.USAR != 1 || len(req.UsageReport) != 1 {
		t.Fatalf("unexpected Session Report: SEID=%#x type=%+v reports=%d",
			req.SEID, req.ReportType, len(req.UsageReport))
	}
	u := req.UsageReport[0]
	if u.URRID.Value != urrID || binary.BigEndian.Uint32(u.URSEQN.Value) != urSeqN {
		t.Fatalf("URR identity: id=%d seq=%x", u.URRID.Value, u.URSEQN.Value)
	}
	if u.UsageReportTrigger.Flags != trigger {
		t.Fatalf("trigger=%#06x, want %#06x", u.UsageReportTrigger.Flags, trigger)
	}
	if u.StartTime == nil || u.EndTime == nil {
		t.Fatal("§7.5.8.3 Start Time and End Time are mandatory for threshold/periodic reports")
	}
	if got := binary.BigEndian.Uint32(u.StartTime.Value); got != uint32(uint64(start)+ntpUnixEpochOffset) {
		t.Fatalf("Start Time=%d", got)
	}
	if u.VolumeMeasurement == nil || len(u.VolumeMeasurement.Value) != 25 ||
		u.VolumeMeasurement.Value[0] != 0x07 {
		t.Fatalf("Volume Measurement=%x", u.VolumeMeasurement.Value)
	}
	if got := binary.BigEndian.Uint64(u.VolumeMeasurement.Value[1:9]); got != 4600 {
		t.Fatalf("total volume=%d, want 4600", got)
	}
	if u.DurationMeasurement == nil || u.DurationMeasurement.Value != 9 {
		t.Fatalf("Duration Measurement=%+v", u.DurationMeasurement)
	}
}

func newCPReportSink(cp *Transport) *cpReportSink {
	s := &cpReportSink{notC: make(chan struct{}, 8)}
	cp.SetHandler(func(hdr *runtime.Header, payload []byte, peer *net.UDPAddr) {
		if hdr.MessageType != genpfcp.MessageTypeSessionReportRequest {
			return
		}
		var req genpfcp.SessionReportRequest
		if err := req.Decode(payload); err != nil {
			return
		}
		req.SEID = hdr.SEID
		s.mu.Lock()
		s.got = append(s.got, &req)
		s.mu.Unlock()
		resp := &genpfcp.SessionReportResponse{
			SEID:           hdr.SEID,
			SequenceNumber: hdr.SequenceNumber,
			Cause:          genpfcp.Cause{Value: CauseRequestAccepted},
		}
		if out, err := stripHeader(resp); err == nil {
			_ = cp.SendResponse(peer, genpfcp.MessageTypeSessionReportResponse,
				hdr.SEID, hdr.SequenceNumber, out)
		}
		s.notC <- struct{}{}
	})
	return s
}

func (s *cpReportSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

func (s *cpReportSink) wait(t *testing.T) *genpfcp.SessionReportRequest {
	t.Helper()
	select {
	case <-s.notC:
	case <-time.After(3 * time.Second):
		t.Fatal("CP never received a Session Report Request")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.got[len(s.got)-1]
}

// establishWithDL drives a §7.5.2 Establishment carrying the SMF's
// standard two-PDR shape: UL PDR 1 → FAR 1 FORW, DL PDR 2 → FAR 2
// BUFF (no NOCP — establishment-phase buffering).
func (r *rig) establishWithDL(t *testing.T, imsi string, cpSEID uint64) *genpfcp.SessionEstablishmentResponse {
	t.Helper()
	req := &genpfcp.SessionEstablishmentRequest{
		NodeID:  genpfcp.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1").To4()},
		CPFSEID: genpfcp.FSEID{SEID: cpSEID, IPv4: net.ParseIP("127.0.0.1").To4()},
		UserID:  &genpfcp.UserID{SUPI: imsi, NAI: "5"},
		CreatePDR: []genpfcp.CreatePDR{
			{
				PDRID:      genpfcp.PacketDetectionRuleID{Value: 1},
				Precedence: genpfcp.Precedence{Value: 255},
				PDI: genpfcp.PDI{
					SourceInterface: genpfcp.SourceInterface{Value: 0}, // Access (UL)
					FTEID:           &runtime.FTEID{CH: true},
				},
				FARID: &genpfcp.FARID{Value: 1},
			},
			{
				PDRID:      genpfcp.PacketDetectionRuleID{Value: 2},
				Precedence: genpfcp.Precedence{Value: 255},
				PDI: genpfcp.PDI{
					SourceInterface: genpfcp.SourceInterface{Value: 1}, // Core (DL)
				},
				FARID: &genpfcp.FARID{Value: 2},
			},
		},
		CreateFAR: []genpfcp.CreateFAR{
			{FARID: genpfcp.FARID{Value: 1}, ApplyAction: genpfcp.ApplyAction{FORW: 1}},
			{FARID: genpfcp.FARID{Value: 2}, ApplyAction: genpfcp.ApplyAction{BUFF: 1}},
		},
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionEstablishmentRequest,
		SEID:    0,
		IEs:     mustIEs(t, req),
	})
	if err != nil {
		t.Fatalf("establishment request: %v", err)
	}
	var resp genpfcp.SessionEstablishmentResponse
	if err := resp.Decode(raw); err != nil {
		t.Fatalf("establishment response decode: %v", err)
	}
	if resp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("establishment cause=%d, want accepted", resp.Cause.Value)
	}
	return &resp
}

// modifyFAR2 sends a §7.5.4 Modification updating FAR 2 with the
// given Apply Action (nil forwarding params for BUFF, a fresh OHC for
// FORW).
func (r *rig) modifyFAR2(t *testing.T, upSEID uint64, aa genpfcp.ApplyAction, withTunnel bool) {
	t.Helper()
	uf := genpfcp.UpdateFAR{
		FARID:       genpfcp.FARID{Value: 2},
		ApplyAction: &aa,
	}
	if withTunnel {
		dst := genpfcp.DestinationInterface{Value: 0}
		uf.UpdateForwardingParameters = &genpfcp.UpdateForwardingParameters{
			DestinationInterface: &dst,
			OuterHeaderCreation: &genpfcp.OuterHeaderCreation{
				Description: runtime.OHCDescGTPUUDPIPv4,
				TEID:        0x5678,
				IPv4:        net.ParseIP("192.168.1.1").To4(),
			},
		}
	}
	req := &genpfcp.SessionModificationRequest{UpdateFAR: []genpfcp.UpdateFAR{uf}}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    upSEID,
		IEs:     mustIEs(t, req),
	})
	if err != nil {
		t.Fatalf("modification request: %v", err)
	}
	var resp genpfcp.SessionModificationResponse
	if err := resp.Decode(raw); err != nil {
		t.Fatalf("modification response decode: %v", err)
	}
	if resp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("modification cause=%d, want accepted", resp.Cause.Value)
	}
}

// TestDLDR_EmittedOncePerEpisode — after the AN-release deactivation
// (Update FAR BUFF+NOCP), the first buffered-DL report produces one
// wire Session Report Request (DLDR, DL PDR ID, CP-SEID addressing);
// duplicates within the same episode are suppressed; a FORW → BUFF+NOCP
// round trip (re-activation, then a later release) opens a new episode.
func TestDLDR_EmittedOncePerEpisode(t *testing.T) {
	r := newRig(t)
	sink := newCPReportSink(r.cp)
	const imsi = "imsi-001010000000201"
	const cpSEID = 0x2001
	resp := r.establishWithDL(t, imsi, cpSEID)
	upSEID := resp.UPFSEID.SEID

	// AN release: deactivate with NOCP (TS 29.244 §8.2.26).
	r.modifyFAR2(t, upSEID, genpfcp.ApplyAction{BUFF: 1, NOCP: 1}, false)

	// First buffered DL packet → one report.
	if err := r.h.ReportDownlinkData(imsi, 5, 1, 0); err != nil {
		t.Fatalf("ReportDownlinkData: %v", err)
	}
	req := sink.wait(t)
	if req.ReportType.DLDR != 1 {
		t.Fatal("Report Type must carry DLDR=1 (§8.2.21)")
	}
	if req.SEID != cpSEID {
		t.Fatalf("report SEID = %#x, want the CP F-SEID %#x (§7.2.2.4.2)", req.SEID, cpSEID)
	}
	if req.DownlinkDataReport == nil || len(req.DownlinkDataReport.PDRID) != 1 ||
		req.DownlinkDataReport.PDRID[0].Value != 2 {
		t.Fatalf("DLDR = %+v, want PDR ID 2 (the DL PDR, §7.5.8.2)", req.DownlinkDataReport)
	}

	// Same episode — suppressed.
	if err := r.h.ReportDownlinkData(imsi, 5, 1, 0); err != nil {
		t.Fatalf("duplicate ReportDownlinkData: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := sink.count(); n != 1 {
		t.Fatalf("CP saw %d reports, want 1 (once per buffering episode)", n)
	}

	// Re-activation (FORW + fresh tunnel) then a later deactivation
	// opens a new episode → a second report goes out.
	r.modifyFAR2(t, upSEID, genpfcp.ApplyAction{FORW: 1}, true)
	r.modifyFAR2(t, upSEID, genpfcp.ApplyAction{BUFF: 1, NOCP: 1}, false)
	if err := r.h.ReportDownlinkData(imsi, 5, 1, 0); err != nil {
		t.Fatalf("new-episode ReportDownlinkData: %v", err)
	}
	sink.wait(t)
	if n := sink.count(); n != 2 {
		t.Fatalf("CP saw %d reports, want 2 (new episode after FORW round-trip)", n)
	}
}

// TestDLDR_DroppedWithoutNOCP — establishment-phase buffering (FAR =
// BUFF without NOCP) must not produce a report: the CP did not ask
// for notification (§8.2.26), and the C dataplane enqueues its DLDR
// record for every buffering episode regardless.
func TestDLDR_DroppedWithoutNOCP(t *testing.T) {
	r := newRig(t)
	sink := newCPReportSink(r.cp)
	const imsi = "imsi-001010000000202"
	r.establishWithDL(t, imsi, 0x2002)

	if err := r.h.ReportDownlinkData(imsi, 5, 1, 0); err != nil {
		t.Fatalf("ReportDownlinkData: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := sink.count(); n != 0 {
		t.Fatalf("CP saw %d reports, want 0 (NOCP not armed)", n)
	}

	// Unknown session — also silently dropped.
	if err := r.h.ReportDownlinkData("imsi-000000000000000", 1, 0, 0); err != nil {
		t.Fatalf("unknown-session ReportDownlinkData: %v", err)
	}
	if n := sink.count(); n != 0 {
		t.Fatalf("CP saw %d reports, want 0", n)
	}
}
