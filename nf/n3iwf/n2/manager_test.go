// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n2

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/internal/logger"
)

// TestManager_NGSetupAndDLDispatch uses an in-memory association,
// waits for the NGSetupRequest, replies NGSetupResponse, then injects a
// DownlinkNASTransport for a registered UE and asserts the per-UE
// callback fires with the expected NAS bytes.
func TestManager_NGSetupAndDLDispatch(t *testing.T) {
	conn := newScriptedConn()

	// Fake AMF goroutine: parse the NGSetupRequest,
	// reply NGSetupResponse, then ship one DL NAS for ranUEID=42.
	amfErrors := make(chan error, 1)
	amfDLSent := make(chan struct{})
	sendDL := make(chan struct{})
	go func() {
		buf := <-conn.sent
		pcode, _ := wire.PeekProcedureCode(buf)
		if pcode != ProcCodeNGSetup {
			amfErrors <- io.ErrUnexpectedEOF
			return
		}
		// Build NGSetupResponse — minimal but well-formed.
		resp := buildMinimalNGSetupResponse(t)
		conn.recv <- scriptedPacket{data: resp}
		<-sendDL
		// Ship DL NAS for ranUEID=42, amfUEID=0xDEADBEEF.
		dl := buildDLNAS(t, 0xDEADBEEF, 42, []byte("\x7e\x00\x55hello-from-amf"))
		conn.recv <- scriptedPacket{data: dl, stream: 1}
		close(amfDLSent)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mgr, err := newManagerWithConn(ctx, conn, testCfg())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Register a UE callback. ranUEID 42 matches what the fake AMF
	// will target.
	got := make(chan *DownlinkNAS, 1)
	mgr.RegisterUE(&UENGAPCtx{
		RANUEID:       42,
		OnDownlinkNAS: func(d *DownlinkNAS) { got <- d },
	})
	close(sendDL)

	// Wait for fake AMF to ship the DL NAS.
	select {
	case <-amfDLSent:
	case err := <-amfErrors:
		t.Fatalf("fake AMF: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for fake AMF to ship DL NAS")
	}

	select {
	case dl := <-got:
		if dl.AMFUENGAPID != 0xDEADBEEF {
			t.Errorf("AMFUENGAPID = %x", dl.AMFUENGAPID)
		}
		if dl.RANUENGAPID != 42 {
			t.Errorf("RANUENGAPID = %d", dl.RANUENGAPID)
		}
		if !bytes.Contains(dl.NASPDU, []byte("hello-from-amf")) {
			t.Errorf("NASPDU = %x", dl.NASPDU)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("DL NAS callback didn't fire")
	}

	if err := mgr.Close(); err != nil {
		t.Logf("close: %v (non-fatal)", err)
	}
}

// TestManager_AllocateRANUEID guards the trivial uint32 wraparound.
func TestManager_AllocateRANUEID(t *testing.T) {
	m := &Manager{nextRANID: 1}
	a := m.AllocateRANUEID()
	b := m.AllocateRANUEID()
	c := m.AllocateRANUEID()
	if a != 1 || b != 2 || c != 3 {
		t.Errorf("ids = %d %d %d, want 1 2 3", a, b, c)
	}
	// Wrap test: nudge nextRANID to max-1 then allocate twice.
	m.nextRANID = ^uint32(0)
	d := m.AllocateRANUEID()
	e := m.AllocateRANUEID()
	if d != ^uint32(0) {
		t.Errorf("wrap: id = %d, want max-uint32", d)
	}
	if e != 1 {
		t.Errorf("wrap: post-wrap id = %d, want 1 (skip 0)", e)
	}
}

// TestManager_DispatchUnknownUE drops messages for un-registered UE
// IDs without panicking.
func TestManager_DispatchUnknownUE(t *testing.T) {
	m := &Manager{
		log:      logger.Get("n3iwf.n2.manager.test"),
		recvDone: make(chan struct{}),
	}
	m.dispatchDL(&DownlinkNAS{RANUENGAPID: 999, NASPDU: []byte{1, 2, 3}})
	m.dispatchICS(&InitialContextSetup{RANUENGAPID: 999, Knh: bytes.Repeat([]byte{0xA5}, 32)})
}

// ─── helpers ─────────────────────────────────────────────────────

type scriptedPacket struct {
	data   []byte
	stream int
	err    error
}

type scriptedConn struct {
	sent      chan []byte
	recv      chan scriptedPacket
	closed    chan struct{}
	closeOnce sync.Once
}

func newScriptedConn() *scriptedConn {
	return &scriptedConn{
		sent:   make(chan []byte, 8),
		recv:   make(chan scriptedPacket, 8),
		closed: make(chan struct{}),
	}
}

func (c *scriptedConn) Send(data []byte, _ int) error {
	select {
	case <-c.closed:
		return io.ErrClosedPipe
	case c.sent <- append([]byte(nil), data...):
		return nil
	}
}

func (c *scriptedConn) Recv() ([]byte, int, error) {
	select {
	case <-c.closed:
		return nil, 0, io.EOF
	case p := <-c.recv:
		return p.data, p.stream, p.err
	}
}

func (c *scriptedConn) RemoteAddr() string { return "in-memory-association" }
func (c *scriptedConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// buildMinimalNGSetupResponse synthesises the minimum-viable
// success-direction NG Setup response: AMFName (mandatory) + a
// PagingDRX (we re-use the request's RelativeAMFCapacity slot only
// if convenient; PagingDRX isn't actually mandatory in the response,
// so just AMFName is the cheapest legal answer).
func buildMinimalNGSetupResponse(t *testing.T) []byte {
	t.Helper()
	cap := genngap.RelativeAMFCapacity(128)
	name := genngap.AMFName("amf-fake-1")
	resp := &genngap.NGSetupResponse{
		ProtocolIEs: []genngap.NGSetupResponseIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFName),
				Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupResponseIEsValue{
					Present: genngap.NGSetupResponseIEsValuePresentAMFName,
					AMFName: &name,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRelativeAMFCapacity),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.NGSetupResponseIEsValue{
					Present:             genngap.NGSetupResponseIEsValuePresentRelativeAMFCapacity,
					RelativeAMFCapacity: &cap,
				},
			},
		},
	}
	inner, err := resp.MarshalAPER()
	if err != nil {
		t.Fatalf("NGSetupResponse encode: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: ProcCodeNGSetup,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("envelope encode: %v", err)
	}
	return pdu
}

func buildDLNAS(t *testing.T, amfID uint64, ranID uint32, nas []byte) []byte {
	t.Helper()
	a := genngap.AMFUENGAPID(amfID)
	r := genngap.RANUENGAPID(ranID)
	n := genngap.NASPDU(append([]byte(nil), nas...))
	dl := &genngap.DownlinkNASTransport{
		ProtocolIEs: []genngap.DownlinkNASTransportIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present:     genngap.DownlinkNASTransportIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &a,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present:     genngap.DownlinkNASTransportIEsValuePresentRANUENGAPID,
					RANUENGAPID: &r,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdNASPDU),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present: genngap.DownlinkNASTransportIEsValuePresentNASPDU,
					NASPDU:  &n,
				},
			},
		},
	}
	inner, err := dl.MarshalAPER()
	if err != nil {
		t.Fatalf("DL NAS encode: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: ProcCodeDownlinkNASTransport,
		Criticality:   wire.CriticalityIgnore,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("envelope encode: %v", err)
	}
	return pdu
}
