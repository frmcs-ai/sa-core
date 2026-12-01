// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodePaging identifies the Paging elementary procedure
// (TS 38.413 §9.4 Table 9.4-1 — id-Paging = 24). Paging is a
// non-UE-associated, class-2 (no response) procedure.
const procCodePaging = 24

// gnbAssoc is one live gNB association plus the TACs it broadcasts —
// enough to decide whether a Paging for a given TAI should go to it.
type gnbAssoc struct {
	conn   IncomingConn
	stream int
	// tacs are the 3-octet TACs from the gNB's SupportedTAList; a UE
	// whose registration-area TAI matches one of these is paged here.
	tacs [][]byte
	// non3gpp marks an association whose NG Setup peer identified
	// itself as an N3IWF (TS 38.413 §9.3.1.5 globalN3IWF-ID choice) —
	// never a paging target.
	non3gpp bool
}

// rememberGnbConn records a gNB association for paging. Called on NG
// Setup success with the parsed context.
func (s *Server) rememberGnbConn(conn IncomingConn, stream int, g *GnbContext) {
	if g == nil {
		return
	}
	var tacs [][]byte
	for _, ta := range g.SupportedTAs {
		if len(ta.TAC) == 3 {
			tacs = append(tacs, append([]byte(nil), ta.TAC...))
		}
	}
	s.gnbConnMu.Lock()
	s.gnbConn[conn.RemoteAddr()] = gnbAssoc{conn: conn, stream: stream, tacs: tacs, non3gpp: g.NonThreeGPP}
	s.gnbConnMu.Unlock()
}

// gnbNonThreeGPP implements the gnbIDResolver access-type lookup: true
// when the association's NG Setup peer is an N3IWF.
func (s *Server) gnbNonThreeGPP(peerAddr string) bool {
	s.gnbConnMu.RLock()
	defer s.gnbConnMu.RUnlock()
	return s.gnbConn[peerAddr].non3gpp
}

// forgetGnbConn drops a gNB association on teardown.
func (s *Server) forgetGnbConn(peer string) {
	s.gnbConnMu.Lock()
	delete(s.gnbConn, peer)
	s.gnbConnMu.Unlock()
}

// PageIdleUE builds the UE's registration-area TAI from its origin
// gNB context (loaded from UDSF) and pages every gNB serving that
// TAC. Implements the namfcomm.Pager contract. Returns the number of
// gNBs paged.
func (s *Server) PageIdleUE(ctx context.Context, gnbGlobalIDHex string, fiveGTMSI []byte) (int, error) {
	g, err := s.store.Get(ctx, gnbGlobalIDHex)
	if err != nil {
		return 0, fmt.Errorf("ngap: load origin gNB %s for paging: %w", gnbGlobalIDHex, err)
	}
	if g == nil || len(g.SupportedTAs) == 0 || len(g.SupportedTAs[0].TAC) != 3 {
		return 0, fmt.Errorf("ngap: origin gNB %s has no usable TAC for paging", gnbGlobalIDHex)
	}
	ta := g.SupportedTAs[0]
	plmn := g.PLMN
	if len(plmn) != 3 && len(ta.BroadcastPLMNs) > 0 && len(ta.BroadcastPLMNs[0]) == 3 {
		plmn = ta.BroadcastPLMNs[0]
	}
	return s.Page(PageParams{
		FiveGTMSI:      fiveGTMSI,
		PLMN:           plmn,
		TAC:            ta.TAC,
		OriginGnbIDHex: gnbGlobalIDHex,
	})
}

// PageParams describes one UE to page (TS 38.413 §9.2.5.4).
type PageParams struct {
	// FiveGTMSI is the 4-octet 5G-TMSI portion of the UE's 5G-S-TMSI
	// (the AMF set/pointer come from this AMF's own identity).
	FiveGTMSI []byte
	// PLMN + TAC identify the UE's registration-area TAI. The Paging
	// is sent to every gNB whose SupportedTAList includes TAC.
	PLMN []byte // 3-octet BCD
	TAC  []byte // 3-octet
	// OriginGnbIDHex is the UE's last-known gNB. When it has no
	// association on this pod but a fresh owner in the UDSF registry,
	// the Paging is additionally forwarded to that pod (forward.go —
	// implementation architecture): the UE's most likely camping gNB
	// gets paged even when its association lives elsewhere. Optional.
	OriginGnbIDHex string
}

// Page sends an NGAP Paging (TS 38.413 §9.2.5.4) for an idle UE to
// every live gNB association serving the UE's registration-area TAC.
// Returns the number of gNBs paged. Zero gNBs is not an error — it
// means no gNB serving that TAC is currently associated with this
// pod (the SMF's ATTEMPTING_TO_REACH_UE stands, and a retry may land
// on a peer that holds the association).
func (s *Server) Page(p PageParams) (int, error) {
	if len(p.FiveGTMSI) != 4 {
		return 0, fmt.Errorf("ngap: Page 5G-TMSI must be 4 octets, got %d", len(p.FiveGTMSI))
	}
	if len(p.PLMN) != 3 || len(p.TAC) != 3 {
		return 0, fmt.Errorf("ngap: Page needs 3-octet PLMN + TAC")
	}
	pdu, err := s.encodePaging(p)
	if err != nil {
		return 0, err
	}

	// Snapshot the matching associations under the lock; send without
	// it held (Send can block on the socket).
	type target struct {
		conn   IncomingConn
		stream int
	}
	var targets []target
	s.gnbConnMu.RLock()
	for _, a := range s.gnbConn {
		if a.non3gpp {
			// An N3IWF broadcasts no paging channel (its SupportedTAList
			// is administrative) — never a Paging target; a UE behind it
			// is reached via the NOTIFICATION procedure instead
			// (TS 24.501 §5.6.3).
			continue
		}
		for _, tac := range a.tacs {
			if bytes.Equal(tac, p.TAC) {
				targets = append(targets, target{a.conn, a.stream})
				break
			}
		}
	}
	s.gnbConnMu.RUnlock()

	sent := 0
	for _, t := range targets {
		if err := t.conn.Send(pdu, t.stream); err != nil {
			s.log.Warn("ngap: Paging send failed", "peer", t.conn.RemoteAddr(), "err", err)
			continue
		}
		sent++
	}

	// Cross-pod leg (forward.go — implementation architecture): the
	// UE's last-known gNB may be associated with a peer pod. Forward
	// the same Paging PDU to its fresh registry owner; a stale or
	// missing owner just skips that gNB — exactly the pre-forwarding
	// behavior for a gNB this pod doesn't hold.
	if p.OriginGnbIDHex != "" {
		if _, local := s.lookupGnbConnByID(p.OriginGnbIDHex); !local {
			if err := s.forwardToOwner(context.Background(), p.OriginGnbIDHex, 0, pdu); err != nil {
				if !errors.Is(err, ErrGnbUnreachable) {
					s.log.Warn("ngap: Paging forward to origin gNB owner failed — skipped",
						"gnb", p.OriginGnbIDHex, "err", err)
				}
			} else {
				sent++
			}
		}
	}
	s.log.Info("ngap: Paging sent", "gnbs", sent, "tac", fmt.Sprintf("% x", p.TAC))
	return sent, nil
}

// encodePaging builds the NGAP Paging PDU (TS 38.413 §9.2.5.4) with
// the two mandatory IEs: UE Paging Identity (5G-S-TMSI) and TAI List
// for Paging. The AMF set/pointer come from this AMF's first served
// GUAMI.
func (s *Server) encodePaging(p PageParams) ([]byte, error) {
	if len(s.identity.ServedGUAMIs) == 0 {
		return nil, fmt.Errorf("ngap: Page requires at least one served GUAMI")
	}
	g0 := s.identity.ServedGUAMIs[0]

	// 5G-S-TMSI = AMF Set ID (10) + AMF Pointer (6) + 5G-TMSI (4 oct).
	setBytes := []byte{byte(g0.AMFSetID >> 2), byte((g0.AMFSetID & 0x3) << 6)}
	setID := genngap.AMFSetID(asnruntime.BitString{Bytes: setBytes, BitLength: 10})
	pointer := genngap.AMFPointer(asnruntime.BitString{Bytes: []byte{g0.AMFPointer << 2}, BitLength: 6})
	tmsi := genngap.FiveGTMSI(append([]byte(nil), p.FiveGTMSI...))

	ueID := genngap.UEPagingIdentity{
		Present: genngap.UEPagingIdentityPresentFiveGSTMSI,
		FiveGSTMSI: &genngap.FiveGSTMSI{
			AMFSetID:   setID,
			AMFPointer: pointer,
			FiveGTMSI:  tmsi,
		},
	}

	taiList := genngap.TAIListForPaging{
		{TAI: genngap.TAI{
			PLMNIdentity: genngap.PLMNIdentity(append([]byte(nil), p.PLMN...)),
			TAC:          genngap.TAC(append([]byte(nil), p.TAC...)),
		}},
	}

	msg := genngap.Paging{
		ProtocolIEs: []genngap.PagingIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdUEPagingIdentity),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.PagingIEsValue{
					Present:          genngap.PagingIEsValuePresentUEPagingIdentity,
					UEPagingIdentity: &ueID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdTAIListForPaging),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.PagingIEsValue{
					Present:          genngap.PagingIEsValuePresentTAIListForPaging,
					TAIListForPaging: &taiList,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal Paging: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodePaging,
		Criticality:   wire.CriticalityIgnore, // TS 38.413 §9.4 — Paging is criticality=ignore
		Value:         inner,
	})
}
