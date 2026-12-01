// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Wire-level tests for the Session-AMBR QER legs (TS 29.244 §7.5.2.5
// Create QER / §7.5.4.5 Update QER) and the recovery-path CP-provided
// F-TEID. A fake UPF captures the raw PFCP bytes; every assertion
// decodes them through the GENERATED codec so what is checked is the
// actual IE encoding on the wire, not client-internal state.
package n4

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	pfcprt "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// captureUPF is a minimal PFCP responder recording the decoded
// session-level requests it accepts.
type captureUPF struct {
	conn *net.UDPConn

	mu            sync.Mutex
	rts           uint32 // §8.2.65 Recovery Time Stamp this fake advertises
	establishes   []pfcp.SessionEstablishmentRequest
	modifications []pfcp.SessionModificationRequest
}

// setRTS simulates a UPF restart: subsequent responses carry the new
// Recovery Time Stamp.
func (u *captureUPF) setRTS(v uint32) {
	u.mu.Lock()
	u.rts = v
	u.mu.Unlock()
}

func (u *captureUPF) currentRTS() uint32 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.rts
}

func startCaptureUPF(t *testing.T) (*captureUPF, string) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upf: resolve: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("upf: listen: %v", err)
	}
	u := &captureUPF{conn: conn, rts: 1}
	go u.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return u, conn.LocalAddr().String()
}

func (u *captureUPF) serve() {
	nodeID := pfcprt.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1")}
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
		rts := pfcp.RecoveryTimeStamp{Value: u.currentRTS()}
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
		case *pfcp.HeartbeatRequest:
			resp := &pfcp.HeartbeatResponse{
				SequenceNumber:    extractSeq(buf[:n]),
				RecoveryTimeStamp: rts,
			}
			out, _ = resp.Encode()
		case *pfcp.SessionEstablishmentRequest:
			u.mu.Lock()
			u.establishes = append(u.establishes, *m)
			u.mu.Unlock()
			resp := &pfcp.SessionEstablishmentResponse{
				SEID:           m.CPFSEID.SEID,
				SequenceNumber: m.SequenceNumber,
				NodeID:         nodeID,
				Cause:          pfcp.Cause{Value: pfcp.CauseRequestAccepted},
				UPFSEID:        &pfcprt.FSEID{SEID: 0x9999, IPv4: net.ParseIP("127.0.0.1")},
			}
			// §7.5.3.2 Created PDR — only for a CH=1 (CHOOSE) PDI,
			// mirroring the real UPF's allocateChooseTEIDs behaviour.
			for i := range m.CreatePDR {
				if m.CreatePDR[i].PDI.FTEID != nil && m.CreatePDR[i].PDI.FTEID.CH {
					resp.CreatedPDR = append(resp.CreatedPDR, pfcp.CreatedPDR{
						PDRID: m.CreatePDR[i].PDRID,
						FTEID: &pfcprt.FTEID{TEID: 0x1234, IPv4: net.ParseIP("127.0.0.1")},
					})
				}
			}
			out, _ = resp.Encode()
		case *pfcp.SessionModificationRequest:
			u.mu.Lock()
			u.modifications = append(u.modifications, *m)
			u.mu.Unlock()
			resp := &pfcp.SessionModificationResponse{
				SEID:           m.SEID,
				SequenceNumber: m.SequenceNumber,
				Cause:          pfcp.Cause{Value: pfcp.CauseRequestAccepted},
			}
			// §7.5.5 Created PDR — a CH=1 Create PDR inside a
			// Modification gets a UP-allocated F-TEID exactly like at
			// establishment (the ULCL N9 leg), mirroring the real
			// handler's allocateChooseTEIDs-on-modify behaviour.
			for i := range m.CreatePDR {
				if m.CreatePDR[i].PDI.FTEID != nil && m.CreatePDR[i].PDI.FTEID.CH {
					resp.CreatedPDR = append(resp.CreatedPDR, pfcp.CreatedPDR{
						PDRID: m.CreatePDR[i].PDRID,
						FTEID: &pfcprt.FTEID{TEID: 0x5678, IPv4: net.ParseIP("127.0.0.1")},
					})
				}
			}
			out, _ = resp.Encode()
		default:
			continue
		}
		_, _ = u.conn.WriteToUDP(out, raddr)
	}
}

func (u *captureUPF) lastEstablish(t *testing.T) pfcp.SessionEstablishmentRequest {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.establishes) == 0 {
		t.Fatal("UPF saw no Session Establishment Request")
	}
	return u.establishes[len(u.establishes)-1]
}

func (u *captureUPF) lastModification(t *testing.T) pfcp.SessionModificationRequest {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.modifications) == 0 {
		t.Fatal("UPF saw no Session Modification Request")
	}
	return u.modifications[len(u.modifications)-1]
}

func startQERClient(t *testing.T, upfAddr string) *Client {
	t.Helper()
	c, err := New(Config{
		UPFAddr:            upfAddr,
		NodeID:             "127.0.0.1",
		RetransmitInterval: time.Second,
		MaxRetries:         2,
	})
	if err != nil {
		t.Fatalf("n4.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatalf("n4.Start: %v", err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	return c
}

// TestEstablish_SessionAMBRAsCreateQER — TS 29.244 §7.5.2.5: the
// Session-AMBR rides as a Create QER whose MBR carries the kbps
// values (§8.2.8), gates open (§8.2.7), and whose QER ID (§8.2.75)
// is referenced by ALL the session's PDRs (Table 7.5.2.5-1).
func TestEstablish_SessionAMBRAsCreateQER(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	res, err := c.EstablishSession(context.Background(), EstablishParams{
		DefaultQFI:   1,
		CPSEID:       1,
		SUPI:         "imsi-001010000000001",
		PDUSessionID: 5,
		UEIP:         netip.MustParseAddr("10.45.0.1"),
		DNN:          "internet",
		AmbrULKbps:   100_000, // 100 Mbps
		AmbrDLKbps:   200_000, // 200 Mbps
	})
	if err != nil {
		t.Fatalf("EstablishSession: %v", err)
	}
	if res.QERID != SessionQERID {
		t.Fatalf("result QERID = %d, want %d", res.QERID, SessionQERID)
	}

	req := upf.lastEstablish(t)
	if len(req.CreateQER) != 1 {
		t.Fatalf("CreateQER count = %d, want 1", len(req.CreateQER))
	}
	q := req.CreateQER[0]
	if q.QERID.Value != SessionQERID {
		t.Fatalf("QER ID = %d, want %d (§8.2.75)", q.QERID.Value, SessionQERID)
	}
	if q.QFI == nil || q.QFI.Value != 1 {
		t.Fatalf("QER QFI = %+v, want configured default QFI 1 (§8.2.16)", q.QFI)
	}
	if q.GateStatus.ULGate != pfcp.GateStatusUlOpen || q.GateStatus.DLGate != pfcp.GateStatusDlOpen {
		t.Fatalf("Gate Status UL/DL = %d/%d, want open/open (§8.2.7)",
			q.GateStatus.ULGate, q.GateStatus.DLGate)
	}
	if q.MBR == nil || q.MBR.UL != 100_000 || q.MBR.DL != 200_000 {
		t.Fatalf("MBR = %+v, want UL=100000 DL=200000 kbps (§8.2.8)", q.MBR)
	}
	if len(req.CreatePDR) != 2 {
		t.Fatalf("CreatePDR count = %d, want 2", len(req.CreatePDR))
	}
	for _, pdr := range req.CreatePDR {
		if len(pdr.PDI.QFI) != 1 || pdr.PDI.QFI[0].Value != 1 {
			t.Fatalf("PDR %d PDI QFI = %+v, want configured default QFI 1 (§8.2.16)",
				pdr.PDRID.Value, pdr.PDI.QFI)
		}
		if len(pdr.QERID) != 1 || pdr.QERID[0].Value != SessionQERID {
			t.Fatalf("PDR %d QER ID = %v, want [%d] — the Session-AMBR QER must be referenced by all PDRs (§7.5.2.5)",
				pdr.PDRID.Value, pdr.QERID, SessionQERID)
		}
	}
}

// TestEstablish_NoAMBRKeepsLegacyShape — with no AMBR in the params
// the request carries neither a Create QER nor QER ID references:
// byte-identical to the pre-QER establishment.
func TestEstablish_NoAMBRKeepsLegacyShape(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	res, err := c.EstablishSession(context.Background(), EstablishParams{
		DefaultQFI:   1,
		CPSEID:       1,
		SUPI:         "imsi-001010000000001",
		PDUSessionID: 5,
		UEIP:         netip.MustParseAddr("10.45.0.1"),
		DNN:          "internet",
	})
	if err != nil {
		t.Fatalf("EstablishSession: %v", err)
	}
	if res.QERID != 0 {
		t.Fatalf("result QERID = %d, want 0 (no QER signalled)", res.QERID)
	}
	req := upf.lastEstablish(t)
	if len(req.CreateQER) != 0 {
		t.Fatalf("CreateQER count = %d, want 0", len(req.CreateQER))
	}
	for _, pdr := range req.CreatePDR {
		if len(pdr.QERID) != 0 {
			t.Fatalf("PDR %d carries QER ID %v without an AMBR", pdr.PDRID.Value, pdr.QERID)
		}
	}
}

// TestUpdateSessionAMBR_SendsUpdateQER — TS 29.244 §7.5.4.5: the
// modified Session-AMBR goes out as Session Modification with an
// Update QER carrying ONLY the QER ID + new MBR (Table 7.5.4.5-1
// NOTE 1: unmodified IEs are omitted).
func TestUpdateSessionAMBR_SendsUpdateQER(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	if err := c.UpdateSessionAMBR(context.Background(), 0x9999, SessionQERID, 50_000, 80_000); err != nil {
		t.Fatalf("UpdateSessionAMBR: %v", err)
	}
	req := upf.lastModification(t)
	if req.SEID != 0x9999 {
		t.Fatalf("SEID = %#x, want 0x9999 (the UP F-SEID)", req.SEID)
	}
	if len(req.UpdateQER) != 1 {
		t.Fatalf("UpdateQER count = %d, want 1", len(req.UpdateQER))
	}
	uq := req.UpdateQER[0]
	if uq.QERID.Value != SessionQERID {
		t.Fatalf("Update QER ID = %d, want %d", uq.QERID.Value, SessionQERID)
	}
	if uq.MBR == nil || uq.MBR.UL != 50_000 || uq.MBR.DL != 80_000 {
		t.Fatalf("Update QER MBR = %+v, want UL=50000 DL=80000 kbps (§8.2.8)", uq.MBR)
	}
	if uq.GateStatus != nil || uq.QFI != nil || uq.GBR != nil {
		t.Fatal("Update QER carries IEs beyond QER ID + MBR (§7.5.4.5 NOTE 1: omit unmodified IEs)")
	}
	// No unrelated modification IEs ride along.
	if len(req.UpdateFAR) != 0 || len(req.UpdatePDR) != 0 {
		t.Fatalf("unexpected UpdateFAR/UpdatePDR in the Update QER modification")
	}
}

// TestEstablish_RecoveryPreservesN3TEID — the recovery path asks for
// the previous N3 tunnel endpoint via a CP-provided PDI F-TEID (CH=0)
// instead of CHOOSE, so the gNB's uplink keeps working across the UPF
// restart without N2 re-signalling.
func TestEstablish_RecoveryPreservesN3TEID(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	res, err := c.EstablishSession(context.Background(), EstablishParams{
		DefaultQFI:   1,
		CPSEID:       1,
		SUPI:         "imsi-001010000000001",
		PDUSessionID: 5,
		UEIP:         netip.MustParseAddr("10.45.0.1"),
		DNN:          "internet",
		AmbrULKbps:   100_000,
		AmbrDLKbps:   200_000,
		N3TEID:       0xBEEF,
		N3Addr:       netip.MustParseAddr("127.0.0.1"),
	})
	if err != nil {
		t.Fatalf("EstablishSession (recovery): %v", err)
	}
	if res.N3TEID != 0xBEEF {
		t.Fatalf("result N3TEID = %#x, want the preserved 0xBEEF", res.N3TEID)
	}

	req := upf.lastEstablish(t)
	var ulPDR *pfcp.CreatePDR
	for i := range req.CreatePDR {
		if req.CreatePDR[i].PDI.SourceInterface.Value == pfcp.SourceInterfaceAccess {
			ulPDR = &req.CreatePDR[i]
		}
	}
	if ulPDR == nil || ulPDR.PDI.FTEID == nil {
		t.Fatal("uplink PDR / PDI F-TEID missing")
	}
	if ulPDR.PDI.FTEID.CH {
		t.Fatal("recovery establishment used CH=1 (CHOOSE); want the CP-provided F-TEID (§8.2.3)")
	}
	if ulPDR.PDI.FTEID.TEID != 0xBEEF {
		t.Fatalf("PDI F-TEID TEID = %#x, want 0xBEEF", ulPDR.PDI.FTEID.TEID)
	}
}

// TestCheck_TracksPeerRecoveryTimeStamp — every Heartbeat Response
// carries the peer's Recovery Time Stamp as a mandatory IE
// (§7.4.2.2); the client exposes the last-seen value for the
// supervisor's restart detection (§8.2.65).
func TestCheck_TracksPeerRecoveryTimeStamp(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	// The Association Setup Response already carried RTS=1 (§7.4.4.2).
	if got := c.PeerRecoveryTimeStamp(); got != 1 {
		t.Fatalf("PeerRecoveryTimeStamp after association = %d, want 1", got)
	}

	// Simulated UPF restart — the next Heartbeat Response advertises
	// the new start time and the client tracks it.
	upf.setRTS(2222)
	if err := c.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got := c.PeerRecoveryTimeStamp(); got != 2222 {
		t.Fatalf("PeerRecoveryTimeStamp after restart heartbeat = %d, want 2222", got)
	}
}
