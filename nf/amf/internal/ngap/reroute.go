// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// NAS Reroute / AMF Reallocation — TS 38.413 §8.6.3, TS 23.502 §4.2.2.2.3.
//
// # WHY THIS MATTERS BEYOND CONFORMANCE
//
// This is the procedure that makes the AMF Set work, and the AMF Set is
// the LB-free scaling path. Without reroute, a UE whose GUAMI belongs to
// another AMF — or whose requested slices this AMF cannot serve — has no
// way to reach the right AMF: the RAN picked us, and we would have to
// either serve it wrongly or reject it. With reroute we hand the ORIGINAL
// InitialUEMessage back to the RAN and tell it which AMF Set to try, so
// the RAN re-delivers it to a peer AMF. Capacity then scales by adding
// AMFs, not by growing a middlebox every association must cross.
//
// WHEN WE REROUTE (TS 23.502 §4.2.2.2.3)
//
//  1. GUAMI-directed: the UE presented a 5G-GUTI whose GUAMI is not one
//     of ours. The owning AMF holds this UE's context, so it must serve
//     it — we reroute to that GUAMI's AMF Set ID.
//  2. Slice-directed: the UE's Requested NSSAI contains no slice this AMF
//     supports. A different AMF Set serves those slices.
//
// Anything else we serve ourselves. In particular we do NOT reroute when
// the UE has no GUTI (initial registration with SUCI) and its slices are
// servable — that is the common case and rerouting it would add a
// round-trip to every registration.
//
// LOOP SAFETY: the RAN, not the AMF, is responsible for not bouncing a UE
// forever (TS 38.413 §8.6.3.2 — the RAN shall not reroute a message it
// has already rerouted). We additionally refuse to reroute toward our OWN
// AMF Set ID, which would be a guaranteed loop.
package ngap

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodeRerouteNASRequest — TS 38.413 §9.4.3 elementary procedure code.
const procCodeRerouteNASRequest = 40

// rerouteDecision says whether to reroute and to which AMF Set.
type rerouteDecision struct {
	Reroute  bool
	AMFSetID uint16 // 10-bit target AMF Set ID
	Reason   string // for logs/metrics only
}

// decideReroute implements the two triggers above. `miKind`/`miHex` are
// the UE's 5GS Mobile Identity as parsed from the Registration Request;
// requestedNssai is its Requested NSSAI (may be empty).
func decideReroute(
	id AMFIdentity,
	miKind, miHex string,
	requestedNssai []gmm.NssfSnssai,
) rerouteDecision {
	// (1) GUAMI-directed. A 5G-GUTI embeds the GUAMI of the AMF that
	// holds the UE context; if it is not ours, that AMF must serve it.
	if miKind == "5G-GUTI" {
		if setID, ok := amfSetIDFromGUTI(miHex); ok && !servesSetID(id, setID) {
			return rerouteDecision{
				Reroute: true, AMFSetID: setID,
				Reason: "guami-not-served",
			}
		}
	}
	// (2) Slice-directed. Reroute only when we can serve NONE of the
	// requested slices — partial overlap is served here, with the
	// unsupported slices simply rejected in the Registration Accept.
	if len(requestedNssai) > 0 && !servesAnySlice(id, requestedNssai) {
		// Target set is operator/NSSF policy; without an NSSF answer we
		// cannot invent one, so let the caller fall back to serving (and
		// rejecting the slices) rather than reroute into the void.
		if setID, ok := sliceTargetSetID(id, requestedNssai); ok {
			return rerouteDecision{
				Reroute: true, AMFSetID: setID,
				Reason: "nssai-not-served",
			}
		}
	}
	return rerouteDecision{}
}

// servesSetID reports whether any served GUAMI carries this AMF Set ID.
func servesSetID(id AMFIdentity, setID uint16) bool {
	for _, g := range id.ServedGUAMIs {
		if g.AMFSetID == setID {
			return true
		}
	}
	return false
}

// servesAnySlice reports whether we advertise at least one requested slice.
func servesAnySlice(id AMFIdentity, requested []gmm.NssfSnssai) bool {
	for _, sup := range id.PLMNSupportList {
		for _, have := range sup.SNSSAIs {
			for _, want := range requested {
				if int(have.SST) != want.SST {
					continue
				}
				// gmm carries SD as hex text; an empty SD matches any.
				if want.SD == "" && len(have.SD) == 0 {
					return true
				}
				if wantSD, err := hexToBytes(want.SD); err == nil &&
					bytes.Equal(have.SD, wantSD) {
					return true
				}
			}
		}
	}
	return false
}

// sliceTargetSetID resolves which AMF Set serves the requested slices.
// Proper resolution is an NSSF query (Nnssf_NSSelection); until that is
// wired we have no basis to pick a target, so we report false and the
// caller serves the UE instead of rerouting it somewhere arbitrary.
func sliceTargetSetID(AMFIdentity, []gmm.NssfSnssai) (uint16, bool) {
	return 0, false
}

// amfSetIDFromGUTI extracts the 10-bit AMF Set ID from a 5G-GUTI hex
// string. Layout after the 3-octet PLMN (TS 23.003 §2.10):
//
//	AMFRegionID  8 bits
//	AMFSetID    10 bits
//	AMFPointer   6 bits
//
// so the Set ID is the top 10 bits of the 2 octets following the region.
func amfSetIDFromGUTI(gutiHex string) (uint16, bool) {
	b, err := hexToBytes(gutiHex)
	if err != nil || len(b) < 6 {
		return 0, false
	}
	// b[0:3] PLMN, b[3] AMFRegionID, b[4:6] = SetID(10) || Pointer(6)
	v := uint16(b[4])<<8 | uint16(b[5])
	return v >> 6, true
}

func hexToBytes(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd-length hex %q", s)
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		hi, okHi := hexNibble(s[2*i])
		lo, okLo := hexNibble(s[2*i+1])
		if !okHi || !okLo {
			return nil, fmt.Errorf("bad hex digit in %q", s)
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

// buildRerouteNASRequest encodes REROUTE NAS REQUEST (TS 38.413 §9.2.6.4).
//
// The NGAP-Message IE carries the ORIGINAL InitialUEMessage bytes — that
// is the whole point of the procedure, and it is the IE the codec used to
// drop silently (see codecs/tools/asn1go/ISSUE-inline-builtin-ies.md).
// Without it the RAN would receive a reroute order with nothing to
// reroute.
func buildRerouteNASRequest(
	ranUeNgapID int64,
	amfUeNgapID int64,
	hasAMFUeNgapID bool,
	originalInitialUEMessage []byte,
	amfSetID uint16,
	allowed []gmm.NssfSnssai,
) ([]byte, error) {
	ranID := genngap.RANUENGAPID(ranUeNgapID)
	ngapMsg := append([]byte(nil), originalInitialUEMessage...)
	// AMF Set ID is a 10-bit BIT STRING (TS 38.413 §9.3.3.15).
	// 10-bit BIT STRING, MSB-aligned (TS 38.413 §9.3.3.15).
	setID := genngap.AMFSetID(asnruntime.BitString{
		Bytes:     []byte{byte(amfSetID >> 2), byte((amfSetID & 0x03) << 6)},
		BitLength: 10,
	})

	ies := []genngap.RerouteNASRequestIEsEntry{
		{
			Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
			Criticality: genngap.CriticalityReject,
			Value: genngap.RerouteNASRequestIEsValue{
				Present:     genngap.RerouteNASRequestIEsValuePresentRANUENGAPID,
				RANUENGAPID: &ranID,
			},
		},
	}
	if hasAMFUeNgapID {
		amfID := genngap.AMFUENGAPID(amfUeNgapID)
		ies = append(ies, genngap.RerouteNASRequestIEsEntry{
			Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
			Criticality: genngap.CriticalityIgnore,
			Value: genngap.RerouteNASRequestIEsValue{
				Present:     genngap.RerouteNASRequestIEsValuePresentAMFUENGAPID,
				AMFUENGAPID: &amfID,
			},
		})
	}
	ies = append(ies,
		genngap.RerouteNASRequestIEsEntry{
			Id:          genngap.ProtocolIEID(genngap.IdNGAPMessage),
			Criticality: genngap.CriticalityReject,
			Value: genngap.RerouteNASRequestIEsValue{
				Present:     genngap.RerouteNASRequestIEsValuePresentNGAPMessage,
				NGAPMessage: &ngapMsg,
			},
		},
		genngap.RerouteNASRequestIEsEntry{
			Id:          genngap.ProtocolIEID(genngap.IdAMFSetID),
			Criticality: genngap.CriticalityReject,
			Value: genngap.RerouteNASRequestIEsValue{
				Present:  genngap.RerouteNASRequestIEsValuePresentAMFSetID,
				AMFSetID: &setID,
			},
		},
	)

	msg := genngap.RerouteNASRequest{ProtocolIEs: ies}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal RerouteNASRequest: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeRerouteNASRequest,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
}

// sendRerouteNASRequest builds and sends the reroute on the same stream
// the InitialUEMessage arrived on, so it stays in that UE's stream and
// cannot be head-of-line blocked behind other UEs' signalling.
func sendRerouteNASRequest(
	_ context.Context,
	conn IncomingConn,
	stream int,
	ranUeNgapID int64,
	originalInitialUEMessage []byte,
	dec rerouteDecision,
	log *slog.Logger,
) error {
	pdu, err := buildRerouteNASRequest(
		ranUeNgapID, 0, false, originalInitialUEMessage, dec.AMFSetID, nil)
	if err != nil {
		return err
	}
	if err := conn.Send(pdu, stream); err != nil {
		return fmt.Errorf("ngap: send RerouteNASRequest: %w", err)
	}
	log.Info("ngap: NAS rerouted to peer AMF set",
		"peer", conn.RemoteAddr(), "ranUeNgapId", ranUeNgapID,
		"amfSetId", dec.AMFSetID, "reason", dec.Reason)
	return nil
}
