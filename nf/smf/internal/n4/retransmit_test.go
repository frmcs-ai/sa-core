// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n4

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	pfcprt "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// lossyUPF is a minimal PFCP responder that always accepts the
// association but drops the first `drop` Heartbeat Requests, so the
// client's TS 29.244 §6.4 retransmission loop is observable.
type lossyUPF struct {
	conn *net.UDPConn

	mu   sync.Mutex
	drop int      // heartbeat requests to swallow before answering
	seqs []uint32 // sequence numbers of every heartbeat received
}

func startLossyUPF(t *testing.T, drop int) (*lossyUPF, string) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upf: resolve: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("upf: listen: %v", err)
	}
	u := &lossyUPF{conn: conn, drop: drop}
	go u.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return u, conn.LocalAddr().String()
}

func (u *lossyUPF) serve() {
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
			seq := extractSeq(buf[:n])
			u.mu.Lock()
			u.seqs = append(u.seqs, seq)
			dropped := u.drop > 0
			if dropped {
				u.drop--
			}
			u.mu.Unlock()
			if dropped {
				continue
			}
			resp := &pfcp.HeartbeatResponse{
				SequenceNumber:    seq,
				RecoveryTimeStamp: rts,
			}
			out, _ = resp.Encode()
		default:
			continue
		}
		_, _ = u.conn.WriteToUDP(out, raddr)
	}
}

func (u *lossyUPF) heartbeatSeqs() []uint32 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]uint32(nil), u.seqs...)
}

func startClient(t *testing.T, upfAddr string, maxRetries int) *Client {
	t.Helper()
	c, err := New(Config{
		UPFAddr:            upfAddr,
		NodeID:             "127.0.0.1",
		RetransmitInterval: 50 * time.Millisecond, // shrink T1 for the test; prod uses timers.TPFCPRetransmit
		MaxRetries:         maxRetries,
		Logger:             nil,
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

// TestExchange_RetransmitsSameSequence — TS 29.244 §6.4: a request is
// retransmitted with the SAME sequence number until a response
// arrives; a late success within the N1 budget completes normally.
func TestExchange_RetransmitsSameSequence(t *testing.T) {
	upf, addr := startLossyUPF(t, 2) // drop the first two heartbeats
	c := startClient(t, addr, 3)

	if err := c.Check(context.Background()); err != nil {
		t.Fatalf("Check should succeed on the 3rd attempt: %v", err)
	}
	seqs := upf.heartbeatSeqs()
	if len(seqs) != 3 {
		t.Fatalf("UPF saw %d heartbeat sends, want 3 (1 initial + 2 retransmits)", len(seqs))
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[0] {
			t.Fatalf("retransmission %d used seq %d, want the original %d (TS 29.244 §6.4)",
				i, seqs[i], seqs[0])
		}
	}
	if !c.AssociationUp() {
		t.Fatal("association should be up after Start")
	}
}

// TestExchange_RetryExhaustion — after 1+N1 unanswered sends the
// exchange fails and reports the exhausted budget.
func TestExchange_RetryExhaustion(t *testing.T) {
	upf, addr := startLossyUPF(t, 1<<30) // drop everything
	c := startClient(t, addr, 2)

	err := c.Check(context.Background())
	if err == nil {
		t.Fatal("Check should fail when the UPF never answers")
	}
	if !strings.Contains(err.Error(), "no response after 3 attempts") {
		t.Fatalf("error should report the exhausted §6.4 budget: %v", err)
	}
	seqs := upf.heartbeatSeqs()
	if len(seqs) != 3 {
		t.Fatalf("UPF saw %d heartbeat sends, want 3 (1 initial + N1=2 retransmits)", len(seqs))
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[0] {
			t.Fatalf("retransmission %d changed the sequence number", i)
		}
	}
}
