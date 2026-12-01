// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// capturingConn records every PDU the server sends, so a drain can be
// asserted on what the RAN would actually have received.
type capturingConn struct {
	mu   sync.Mutex
	sent [][]byte
	addr string
}

func (c *capturingConn) Send(b []byte, _ int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, append([]byte(nil), b...))
	return nil
}
func (c *capturingConn) RemoteAddr() string { return c.addr }
func (c *capturingConn) Close() error       { return nil }

// Recv is never driven in these tests — the drain only sends. Block on
// a never-closed channel rather than returning EOF, so an accidental
// read would hang visibly instead of silently looking like a closed
// association.
func (c *capturingConn) Recv() ([]byte, int, error) {
	select {}
}

func (c *capturingConn) procedures(t *testing.T) []uint8 {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []uint8
	for _, b := range c.sent {
		env, err := wire.Decode(b)
		if err != nil {
			t.Fatalf("undecodable PDU from drain: %v", err)
		}
		out = append(out, uint8(env.ProcedureCode))
	}
	return out
}

func drainServer(t *testing.T, conn *capturingConn) *Server {
	t.Helper()
	s := &Server{
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		relCapacity: 128,
		gnbConn:     map[string]gnbAssoc{},
		gnbByPeer:   map[string]string{},
		ueConn:      map[int64]ueConn{},
	}
	if conn != nil {
		s.gnbConn[conn.addr] = gnbAssoc{conn: conn, stream: 0}
	}
	return s
}

// The whole point: a drain must TELL the RAN before going away, in the
// documented order, rather than dropping associations.
func TestDrainTellsTheRANBeforeLeaving(t *testing.T) {
	conn := &capturingConn{addr: "gnb-1:38412"}
	s := drainServer(t, conn)

	err := s.Drain(context.Background(), DrainConfig{
		Endpoints: []netip.Addr{netip.MustParseAddr("10.20.30.40")},
		Deadline:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("drain: %v", err)
	}

	procs := s.gnbConnFirst(t).procedures(t)
	if len(procs) < 3 {
		t.Fatalf("drain sent %d PDUs, want at least 3 (capacity, overload, TNL remove): %v", len(procs), procs)
	}
	// 1. capacity floor, 2. overload start, 3. TNL withdrawal.
	want := []uint8{procCodeAMFConfigurationUpdate, procCodeOverloadStart, procCodeAMFConfigurationUpdate}
	for i, w := range want {
		if procs[i] != w {
			t.Errorf("PDU %d = procedure %d, want %d (order: capacity, overload, TNL remove)", i, procs[i], w)
		}
	}
}

func (s *Server) gnbConnFirst(t *testing.T) *capturingConn {
	t.Helper()
	s.gnbConnMu.RLock()
	defer s.gnbConnMu.RUnlock()
	for _, a := range s.gnbConn {
		c, ok := a.conn.(*capturingConn)
		if !ok {
			t.Fatal("unexpected conn type")
		}
		return c
	}
	t.Fatal("no gNB association")
	return nil
}

// Emergency traffic must survive a drain. This asserts the specific
// Overload Action, because picking the wrong one would silently block
// emergency calls on a railway network.
func TestOverloadStartPermitsEmergency(t *testing.T) {
	pdu, err := encodeOverloadStart(
		genngap.OverloadActionPermitEmergencySessionsAndMobileTerminatedServicesOnly, 99)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if env.ProcedureCode != procCodeOverloadStart {
		t.Fatalf("procedure = %d, want %d", env.ProcedureCode, procCodeOverloadStart)
	}
	// The procedure is CRITICALITY ignore per NGAP-PDU-Descriptions.asn,
	// so a gNB without the feature drops the message instead of failing
	// the association.
	if env.Criticality != wire.CriticalityIgnore {
		t.Errorf("criticality = %v, want ignore", env.Criticality)
	}

	var msg genngap.OverloadStart
	if err := msg.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var sawAction, sawReduction bool
	for i := range msg.ProtocolIEs {
		ie := &msg.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFOverloadResponse):
			sawAction = true
			act := *ie.Value.OverloadResponse.OverloadAction
			if act != genngap.OverloadActionPermitEmergencySessionsAndMobileTerminatedServicesOnly {
				t.Errorf("overload action = %v — a draining AMF must still permit emergency sessions", act)
			}
		case int64(genngap.IdAMFTrafficLoadReductionIndication):
			sawReduction = true
			if v := int64(*ie.Value.TrafficLoadReductionIndication); v != 99 {
				t.Errorf("traffic load reduction = %d, want 99", v)
			}
		}
	}
	if !sawAction || !sawReduction {
		t.Fatalf("missing IEs: action=%v reduction=%v", sawAction, sawReduction)
	}
}

func TestOverloadStartRejectsOutOfRangeReduction(t *testing.T) {
	for _, bad := range []int64{0, 100, -1} {
		if _, err := encodeOverloadStart(genngap.OverloadActionRejectNonEmergencyMoDt, bad); err == nil {
			t.Errorf("reduction %d accepted; ASN.1 bound is 1..99", bad)
		}
	}
}

func TestOverloadStopEncodes(t *testing.T) {
	pdu, err := encodeOverloadStop()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if env.ProcedureCode != procCodeOverloadStop {
		t.Fatalf("procedure = %d, want %d", env.ProcedureCode, procCodeOverloadStop)
	}
}

// A drain must not hang forever because one gNB kept sending. The
// deadline is what stops a stuck peer from holding a pod open until
// Kubernetes SIGKILLs it.
func TestDrainRespectsDeadlineWithWorkInFlight(t *testing.T) {
	conn := &capturingConn{addr: "gnb-1:38412"}
	s := drainServer(t, conn)
	s.inFlight.Add(1) // never completes

	start := time.Now()
	err := s.Drain(context.Background(), DrainConfig{Deadline: 400 * time.Millisecond})
	elapsed := time.Since(start)

	if err != ErrDrainDeadline {
		t.Fatalf("err = %v, want ErrDrainDeadline", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("drain took %s — deadline not enforced", elapsed)
	}
	// It must still have told the RAN before giving up.
	if len(conn.procedures(t)) == 0 {
		t.Error("drain timed out without sending anything to the RAN")
	}
}

// Quiet drain: nothing in flight, so it settles and returns cleanly.
func TestDrainCompletesWhenQuiet(t *testing.T) {
	conn := &capturingConn{addr: "gnb-1:38412"}
	s := drainServer(t, conn)

	if err := s.Drain(context.Background(), DrainConfig{Deadline: 10 * time.Second}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if !s.Draining() {
		t.Error("Draining() false after a drain")
	}
}

// Stop() during shutdown can race with a lifecycle retry; a second
// Drain must be a no-op rather than re-sending overload to the RAN.
func TestDrainIsIdempotent(t *testing.T) {
	conn := &capturingConn{addr: "gnb-1:38412"}
	s := drainServer(t, conn)

	if err := s.Drain(context.Background(), DrainConfig{Deadline: 3 * time.Second}); err != nil {
		t.Fatalf("first drain: %v", err)
	}
	first := len(conn.procedures(t))

	if err := s.Drain(context.Background(), DrainConfig{Deadline: 3 * time.Second}); err != nil {
		t.Fatalf("second drain: %v", err)
	}
	if got := len(conn.procedures(t)); got != first {
		t.Fatalf("second drain sent %d more PDUs; want it to be a no-op", got-first)
	}
}

// A cancelled context is the caller giving up, and must be reported as
// such rather than as a drain timeout.
func TestDrainHonoursContextCancellation(t *testing.T) {
	conn := &capturingConn{addr: "gnb-1:38412"}
	s := drainServer(t, conn)
	s.inFlight.Add(1)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(300 * time.Millisecond)
		cancel()
	}()
	err := s.Drain(ctx, DrainConfig{Deadline: 30 * time.Second})
	if err != context.Canceled {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// Drain must work in a deployment that never advertised extra N2
// endpoints — the withdrawal step is skipped, not failed.
func TestDrainWithNoEndpointsSkipsWithdrawal(t *testing.T) {
	conn := &capturingConn{addr: "gnb-1:38412"}
	s := drainServer(t, conn)

	if err := s.Drain(context.Background(), DrainConfig{Deadline: 3 * time.Second}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	procs := conn.procedures(t)
	// capacity + overload only; no second config-update for withdrawal.
	if len(procs) != 2 {
		t.Fatalf("sent %v, want exactly capacity + overload", procs)
	}
}

// In-flight must be tracked even for PDUs that fail to decode: they
// still consumed the goroutine and the time, and a gauge counting only
// successes would read low exactly when the AMF is drowning in junk.
func TestInFlightCountsMalformedPDUs(t *testing.T) {
	s := drainServer(t, nil)
	observed := make(chan int64, 1)
	s.observeProc = func() func() {
		observed <- s.InFlight()
		return func() {}
	}
	s.dispatch(context.Background(), &capturingConn{addr: "x"}, []byte{0xff, 0xff}, 0)

	select {
	case n := <-observed:
		if n != 1 {
			t.Fatalf("in-flight during dispatch = %d, want 1", n)
		}
	default:
		t.Fatal("observer never ran")
	}
	if got := s.InFlight(); got != 0 {
		t.Fatalf("in-flight = %d after dispatch, want 0", got)
	}
}
