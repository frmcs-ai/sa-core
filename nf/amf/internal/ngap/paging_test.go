// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"sync"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// addrConn is a capConn with a settable RemoteAddr so several gNB
// associations can be distinguished in the registry.
type addrConn struct {
	mu   sync.Mutex
	sent [][]byte
	addr string
}

func (c *addrConn) Send(data []byte, _ int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, append([]byte(nil), data...))
	return nil
}
func (c *addrConn) Recv() ([]byte, int, error) { select {} }
func (c *addrConn) RemoteAddr() string         { return c.addr }
func (c *addrConn) Close() error               { return nil }
func (c *addrConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sent)
}

func pagingTestServer() *Server {
	s := newTestServer()
	s.identity = AMFIdentity{
		AMFName: "test-amf",
		ServedGUAMIs: []ServedGUAMI{{
			PLMN:        []byte{0x02, 0xf8, 0x39},
			AMFRegionID: 0x01,
			AMFSetID:    0x001,
			AMFPointer:  0x00,
		}},
	}
	return s
}

// TestPage_SendsToMatchingTAC verifies that Page targets only the gNB
// associations serving the UE's registration-area TAC, and that the
// wire PDU is a well-formed NGAP Paging (TS 38.413 §9.2.5.4) carrying
// the 5G-S-TMSI and TAI List for Paging.
func TestPage_SendsToMatchingTAC(t *testing.T) {
	s := pagingTestServer()

	tac1 := []byte{0x00, 0x00, 0x01}
	tac2 := []byte{0x00, 0x00, 0x02}

	inArea := &addrConn{addr: "gnb-a:1"}
	otherArea := &addrConn{addr: "gnb-b:1"}
	s.rememberGnbConn(inArea, 0, &GnbContext{
		GlobalGnbIDHex: "aaaa",
		PLMN:           []byte{0x02, 0xf8, 0x39},
		SupportedTAs:   []SupportedTAItem{{TAC: tac1}},
	})
	s.rememberGnbConn(otherArea, 0, &GnbContext{
		GlobalGnbIDHex: "bbbb",
		PLMN:           []byte{0x02, 0xf8, 0x39},
		SupportedTAs:   []SupportedTAItem{{TAC: tac2}},
	})

	tmsi := []byte{0xde, 0xad, 0xbe, 0xef}
	n, err := s.Page(PageParams{FiveGTMSI: tmsi, PLMN: []byte{0x02, 0xf8, 0x39}, TAC: tac1})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if n != 1 {
		t.Fatalf("paged %d gNBs, want 1 (only the TAC-matching gNB)", n)
	}
	if inArea.count() != 1 {
		t.Fatalf("in-area gNB got %d PDUs, want 1", inArea.count())
	}
	if otherArea.count() != 0 {
		t.Fatalf("other-area gNB got %d PDUs, want 0", otherArea.count())
	}

	// Decode the wire PDU and assert it's a Paging with the right IEs.
	env, err := wire.Decode(inArea.sent[0])
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.ProcedureCode != procCodePaging {
		t.Fatalf("procedureCode=%d, want %d (Paging)", env.ProcedureCode, procCodePaging)
	}
	var pg genngap.Paging
	if err := pg.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode Paging: %v", err)
	}
	var gotTMSI []byte
	var gotTAC []byte
	for i := range pg.ProtocolIEs {
		v := &pg.ProtocolIEs[i].Value
		if v.UEPagingIdentity != nil && v.UEPagingIdentity.FiveGSTMSI != nil {
			gotTMSI = []byte(v.UEPagingIdentity.FiveGSTMSI.FiveGTMSI)
		}
		if v.TAIListForPaging != nil && len(*v.TAIListForPaging) > 0 {
			gotTAC = []byte((*v.TAIListForPaging)[0].TAI.TAC)
		}
	}
	if string(gotTMSI) != string(tmsi) {
		t.Fatalf("Paging 5G-TMSI=% x, want % x", gotTMSI, tmsi)
	}
	if string(gotTAC) != string(tac1) {
		t.Fatalf("Paging TAI TAC=% x, want % x", gotTAC, tac1)
	}
}

// TestPage_NoMatchingGnb returns zero without error when no associated
// gNB serves the TAC (the SMF's ATTEMPTING_TO_REACH_UE stands).
func TestPage_NoMatchingGnb(t *testing.T) {
	s := pagingTestServer()
	s.rememberGnbConn(&addrConn{addr: "gnb-a:1"}, 0, &GnbContext{
		SupportedTAs: []SupportedTAItem{{TAC: []byte{0x00, 0x00, 0x09}}},
	})
	n, err := s.Page(PageParams{
		FiveGTMSI: []byte{1, 2, 3, 4},
		PLMN:      []byte{0x02, 0xf8, 0x39},
		TAC:       []byte{0x00, 0x00, 0x01},
	})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if n != 0 {
		t.Fatalf("paged %d, want 0", n)
	}
}

// TestForgetGnbConn drops the association so a later Page skips it.
func TestForgetGnbConn(t *testing.T) {
	s := pagingTestServer()
	c := &addrConn{addr: "gnb-a:1"}
	s.rememberGnbConn(c, 0, &GnbContext{SupportedTAs: []SupportedTAItem{{TAC: []byte{0, 0, 1}}}})
	s.forgetGnbConn("gnb-a:1")
	n, _ := s.Page(PageParams{FiveGTMSI: []byte{1, 2, 3, 4}, PLMN: []byte{0x02, 0xf8, 0x39}, TAC: []byte{0, 0, 1}})
	if n != 0 {
		t.Fatalf("paged %d after forget, want 0", n)
	}
}
