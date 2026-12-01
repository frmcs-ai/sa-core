// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"log/slog"
	"sync"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// capConn is an in-memory IncomingConn that records what the AMF sent.
type capConn struct {
	mu     sync.Mutex
	sent   [][]byte
	stream int
}

func (c *capConn) Send(data []byte, stream int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, append([]byte(nil), data...))
	c.stream = stream
	return nil
}
func (c *capConn) Recv() ([]byte, int, error) { select {} }
func (c *capConn) RemoteAddr() string         { return "test-gnb:0" }
func (c *capConn) Close() error               { return nil }

func newTestServer() *Server {
	return &Server{
		log:       slog.Default(),
		gnbByPeer: make(map[string]string),
		ueConn:    make(map[int64]ueConn),
		gnbConn:   make(map[string]gnbAssoc),
	}
}

// TestDeliverN1N2_PDUSessionResourceSetup verifies that an
// SMF-initiated N1/N2 with a setup transfer is delivered to the UE's
// gNB as a PDU Session Resource Setup Request (TS 38.413 §9.2.1.1)
// carrying the N1 NAS message and the N2 transfer.
func TestDeliverN1N2_PDUSessionResourceSetup(t *testing.T) {
	s := newTestServer()
	conn := &capConn{}
	const amfID, ranID = int64(0x1122334455), int64(0x66778899)
	s.rememberUEConn(amfID, conn, 3)

	n1 := []byte{0x7e, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02, 0x68} // opaque protected 5GMM wire PDU
	n2 := []byte{0xaa, 0xbb, 0xcc}                               // stub setup transfer APER blob
	err := s.DeliverN1N2(N1N2{
		AMFUENGAPID:                 amfID,
		RANUENGAPID:                 ranID,
		PDUSessionID:                5,
		N1:                          n1,
		N2SetupTransfer:             n2,
		SST:                         1,
		SD:                          []byte{0x01, 0x02, 0x03},
		UEAggregateMaximumBitRateUL: 100_000_000,
		UEAggregateMaximumBitRateDL: 500_000_000,
	})
	if err != nil {
		t.Fatalf("DeliverN1N2: %v", err)
	}

	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.sent) != 1 {
		t.Fatalf("sent %d PDUs, want 1", len(conn.sent))
	}
	if conn.stream != 3 {
		t.Fatalf("sent on stream %d, want 3 (the UE's bound stream)", conn.stream)
	}

	env, err := wire.Decode(conn.sent[0])
	if err != nil {
		t.Fatalf("decode NGAP envelope: %v", err)
	}
	if env.ProcedureCode != procCodePDUSessionResourceSetup {
		t.Fatalf("procedureCode = %d, want %d (PDU Session Resource Setup)", env.ProcedureCode, procCodePDUSessionResourceSetup)
	}
	var req genngap.PDUSessionResourceSetupRequest
	if err := req.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode PDUSessionResourceSetupRequest: %v", err)
	}

	var gotAMF, gotRAN int64
	var list *genngap.PDUSessionResourceSetupListSUReq
	var ueAMBR *genngap.UEAggregateMaximumBitRate
	for i := range req.ProtocolIEs {
		ie := &req.ProtocolIEs[i]
		switch {
		case ie.Value.AMFUENGAPID != nil:
			gotAMF = int64(*ie.Value.AMFUENGAPID)
		case ie.Value.RANUENGAPID != nil:
			gotRAN = int64(*ie.Value.RANUENGAPID)
		case ie.Value.PDUSessionResourceSetupListSUReq != nil:
			list = ie.Value.PDUSessionResourceSetupListSUReq
		case ie.Value.UEAggregateMaximumBitRate != nil:
			ueAMBR = ie.Value.UEAggregateMaximumBitRate
		}
	}
	if ueAMBR == nil || uint64(ueAMBR.UEAggregateMaximumBitRateUL) != 100_000_000 ||
		uint64(ueAMBR.UEAggregateMaximumBitRateDL) != 500_000_000 {
		t.Fatalf("UE-AMBR = %+v, want provisioned 100/500 Mbps", ueAMBR)
	}
	if gotAMF != amfID || gotRAN != ranID {
		t.Fatalf("NGAP IDs = amf %#x ran %#x, want %#x/%#x", gotAMF, gotRAN, amfID, ranID)
	}
	if list == nil || len(*list) != 1 {
		t.Fatalf("setup list = %v, want exactly 1 item", list)
	}
	item := (*list)[0]
	if int(item.PDUSessionID) != 5 {
		t.Fatalf("item PDU session ID = %d, want 5", item.PDUSessionID)
	}
	// NGAP carries the GMM-produced security-protected NAS PDU
	// transparently; it must neither wrap nor alter NAS security bytes.
	if item.PDUSessionNASPDU == nil || string(*item.PDUSessionNASPDU) != string(n1) {
		t.Fatalf("item NAS-PDU = %x, want opaque protected NAS %x",
			item.PDUSessionNASPDU, n1)
	}
	if string(item.PDUSessionResourceSetupRequestTransfer) != string(n2) {
		t.Fatalf("item transfer = %x, want %x", item.PDUSessionResourceSetupRequestTransfer, n2)
	}
	if len(item.SNSSAI.SST) != 1 || item.SNSSAI.SST[0] != 1 {
		t.Fatalf("item SST = %v, want [1]", item.SNSSAI.SST)
	}
	if item.SNSSAI.SD == nil || len(*item.SNSSAI.SD) != 3 {
		t.Fatalf("item SD = %v, want 3 bytes", item.SNSSAI.SD)
	}
}

// TestDeliverN1N2_NoConn asserts a UE with no live association yields
// ErrNoUEConn (the Namf handler maps this to ATTEMPTING_TO_REACH_UE).
func TestDeliverN1N2_NoConn(t *testing.T) {
	s := newTestServer()
	err := s.DeliverN1N2(N1N2{AMFUENGAPID: 999, N1: []byte{0x2e}})
	if err != ErrNoUEConn {
		t.Fatalf("err = %v, want ErrNoUEConn", err)
	}
}

// TestForgetConnUEs drops every UE bound to a dying association.
func TestForgetConnUEs(t *testing.T) {
	s := newTestServer()
	a, b := &capConn{}, &capConn{}
	s.rememberUEConn(1, a, 0)
	s.rememberUEConn(2, a, 0)
	s.rememberUEConn(3, b, 0)
	s.forgetConnUEs(a)
	if _, ok := s.lookupUEConn(1); ok {
		t.Fatal("UE 1 still bound to dead conn a")
	}
	if _, ok := s.lookupUEConn(2); ok {
		t.Fatal("UE 2 still bound to dead conn a")
	}
	if _, ok := s.lookupUEConn(3); !ok {
		t.Fatal("UE 3 wrongly dropped (bound to live conn b)")
	}
}
