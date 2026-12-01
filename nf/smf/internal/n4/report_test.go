// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// report_test.go — wire tests for the AN-Release / DDN legs of the N4
// client: the §7.5.4 deactivation carries Apply Action BUFF+NOCP
// (TS 29.244 §8.2.26), and UPF-initiated §7.5.8 Session Report
// Requests arriving on the client socket are decoded, handed to the
// registered handler, and answered with a §7.5.9 Session Report
// Response.
package n4

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	pfcprt "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// reportUPF is a minimal PFCP responder that accepts the association,
// records Session Modification Requests, and can originate a Session
// Report Request toward the CP address it learned.
type reportUPF struct {
	conn *net.UDPConn

	mu       sync.Mutex
	mods     []*pfcp.SessionModificationRequest
	cpAddr   *net.UDPAddr
	respCh   chan *pfcp.SessionReportResponse
	respSeen []*pfcp.SessionReportResponse
}

func startReportUPF(t *testing.T) (*reportUPF, string) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upf: resolve: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("upf: listen: %v", err)
	}
	u := &reportUPF{conn: conn, respCh: make(chan *pfcp.SessionReportResponse, 4)}
	go u.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return u, conn.LocalAddr().String()
}

func (u *reportUPF) serve() {
	nodeID := pfcprt.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1")}
	rts := pfcp.RecoveryTimeStamp{Value: 1}
	buf := make([]byte, 65536)
	for {
		n, raddr, err := u.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg, err := pfcp.DecodePFCPMessage(buf[:n])
		if err != nil {
			continue
		}
		u.mu.Lock()
		u.cpAddr = raddr
		u.mu.Unlock()
		var out []byte
		switch m := msg.(type) {
		case *pfcp.AssociationSetupRequest:
			resp := &pfcp.AssociationSetupResponse{
				SequenceNumber:    m.SequenceNumber,
				NodeID:            nodeID,
				Cause:             pfcp.Cause{Value: pfcp.CauseRequestAccepted},
				RecoveryTimeStamp: rts,
			}
			out, _ = resp.Encode()
		case *pfcp.SessionModificationRequest:
			u.mu.Lock()
			u.mods = append(u.mods, m)
			u.mu.Unlock()
			resp := &pfcp.SessionModificationResponse{
				SEID:           m.SEID,
				SequenceNumber: m.SequenceNumber,
				Cause:          pfcp.Cause{Value: pfcp.CauseRequestAccepted},
			}
			out, _ = resp.Encode()
		case *pfcp.SessionReportResponse:
			u.mu.Lock()
			u.respSeen = append(u.respSeen, m)
			u.mu.Unlock()
			select {
			case u.respCh <- m:
			default:
			}
			continue
		default:
			continue
		}
		_, _ = u.conn.WriteToUDP(out, raddr)
	}
}

// sendReport originates a §7.5.8 Session Report Request toward the CP.
func (u *reportUPF) sendReport(t *testing.T, seid uint64, seq uint32) {
	t.Helper()
	u.mu.Lock()
	cp := u.cpAddr
	u.mu.Unlock()
	if cp == nil {
		t.Fatal("UPF has not learned the CP address yet")
	}
	req := &pfcp.SessionReportRequest{
		SEID:           seid,
		SequenceNumber: seq,
		ReportType:     pfcp.ReportType{DLDR: 1},
		DownlinkDataReport: &pfcp.DownlinkDataReport{
			PDRID: []pfcp.PacketDetectionRuleID{{Value: 2}},
		},
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatalf("encode report: %v", err)
	}
	if _, err := u.conn.WriteToUDP(raw, cp); err != nil {
		t.Fatalf("send report: %v", err)
	}
}

// TestDeactivateDownlink_WirePin — the deactivation's Update FAR must
// carry Apply Action BUFF=1 NOCP=1 (TS 29.244 §8.2.26) with no new
// forwarding parameters, on FAR 2.
func TestDeactivateDownlink_WirePin(t *testing.T) {
	upf, addr := startReportUPF(t)
	c := startClient(t, addr, 1)

	if err := c.DeactivateDownlink(context.Background(), 0xBEEF); err != nil {
		t.Fatalf("DeactivateDownlink: %v", err)
	}
	upf.mu.Lock()
	defer upf.mu.Unlock()
	if len(upf.mods) != 1 {
		t.Fatalf("UPF saw %d modifications, want 1", len(upf.mods))
	}
	m := upf.mods[0]
	if m.SEID != 0xBEEF {
		t.Fatalf("modification SEID = %#x, want 0xBEEF", m.SEID)
	}
	if len(m.UpdateFAR) != 1 {
		t.Fatalf("UpdateFAR count = %d, want 1", len(m.UpdateFAR))
	}
	uf := m.UpdateFAR[0]
	if uf.FARID.Value != 2 {
		t.Fatalf("FAR ID = %d, want 2 (the DL FAR)", uf.FARID.Value)
	}
	if uf.ApplyAction == nil || uf.ApplyAction.BUFF != 1 || uf.ApplyAction.NOCP != 1 {
		t.Fatalf("Apply Action = %+v, want BUFF=1 NOCP=1 (§8.2.26)", uf.ApplyAction)
	}
	if uf.ApplyAction.FORW == 1 || uf.ApplyAction.DROP == 1 {
		t.Fatalf("Apply Action must not carry FORW/DROP: %+v", uf.ApplyAction)
	}
	if uf.UpdateForwardingParameters != nil {
		t.Fatal("deactivation must not carry new forwarding parameters (tunnel dropped)")
	}
}

// TestSessionReport_ListenerRespondsAndDispatches — a UPF-initiated
// Session Report Request on the client socket reaches the registered
// handler and is answered with a Session Report Response echoing the
// sequence number and carrying the handler's SEID + cause.
func TestSessionReport_ListenerRespondsAndDispatches(t *testing.T) {
	upf, addr := startReportUPF(t)
	c := startClient(t, addr, 1)

	got := make(chan *pfcp.SessionReportRequest, 1)
	c.SetSessionReportHandler(func(_ context.Context, req *pfcp.SessionReportRequest) (uint64, uint8) {
		got <- req
		return 0xABCD, pfcp.CauseRequestAccepted
	})

	upf.sendReport(t, 0x1111, 42)

	select {
	case req := <-got:
		if req.SEID != 0x1111 || req.ReportType.DLDR != 1 {
			t.Fatalf("handler got SEID=%#x DLDR=%d, want 0x1111/1", req.SEID, req.ReportType.DLDR)
		}
		if req.DownlinkDataReport == nil || len(req.DownlinkDataReport.PDRID) != 1 ||
			req.DownlinkDataReport.PDRID[0].Value != 2 {
			t.Fatalf("handler got DLDR %+v, want PDR ID 2", req.DownlinkDataReport)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler never invoked")
	}

	select {
	case resp := <-upf.respCh:
		if resp.SequenceNumber != 42 {
			t.Fatalf("response seq = %d, want the echoed 42 (§7.2.2.4.1)", resp.SequenceNumber)
		}
		if resp.SEID != 0xABCD {
			t.Fatalf("response SEID = %#x, want the handler's 0xABCD (§7.2.2.4.2)", resp.SEID)
		}
		if resp.Cause.Value != pfcp.CauseRequestAccepted {
			t.Fatalf("response cause = %d, want accepted", resp.Cause.Value)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("UPF never received the Session Report Response")
	}
}

// TestSessionReport_NoHandlerRejected — without a wired handler the
// client still answers (cause 64) instead of leaving the UP function
// to retransmit into the void.
func TestSessionReport_NoHandlerRejected(t *testing.T) {
	upf, addr := startReportUPF(t)
	_ = startClient(t, addr, 1)

	upf.sendReport(t, 0x2222, 7)
	select {
	case resp := <-upf.respCh:
		if resp.Cause.Value != pfcp.CauseRequestRejected {
			t.Fatalf("cause = %d, want 64 (request rejected)", resp.Cause.Value)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no Session Report Response")
	}
}
