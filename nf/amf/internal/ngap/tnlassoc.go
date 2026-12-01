// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// tnlassoc.go — AMF TNL Association To Add / To Remove, carried in AMF
// CONFIGURATION UPDATE (TS 38.413 §9.2.6.7, IEs §9.3.3.20/§9.3.1.44).
//
// WHY THIS MATTERS: it lets THIS AMF's set of N2 addresses change
// without a RAN configuration change. Adding a second N2 VIP (another
// AZ, another node pool, an address migration) becomes "tell the gNBs
// to also associate here"; draining one is the mirror image via the To
// Remove list. The gNB opens and closes the associations itself.
//
// SCOPE — read this before over-claiming it: the lists carry the TNL
// endpoints of the AMF sending them (§9.2.6.7). They are NOT a
// discovery channel for a DIFFERENT AMF or AMF set. A brand-new set
// still has to reach the RAN's configuration once, because no gNB is
// associated with it yet to be told anything. That is a rare,
// set-granularity planning action — not the per-pod churn an LB was
// hiding.
//
// Which is the point: the LB's real job was never per-UE routing
// (inside a set every replica is interchangeable — see
// nf/amf/pointerclaim.go), it was holding ONE address still while the
// AMF fleet moved underneath. This procedure does that in the
// protocol, where 3GPP put it, for everything except the first
// introduction of a set. See docs/N2-SCALING-ARCHITECTURE.md.
//
// Both list IEs are CRITICALITY ignore per NGAP-PDU-Contents.asn
// (id-AMF-TNLAssociationToAddList / ToRemoveList), so a gNB that does
// not implement them ignores the IE and keeps its current associations
// rather than rejecting the whole update.
package ngap

import (
	"errors"
	"fmt"
	"net/netip"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// maxTNLListLen — the ASN.1 bound on both lists (SIZE(1..maxnoofTNLAssociationsForAMF)).
const maxTNLListLen = 32

// TNLUsage says what an endpoint may carry (TS 38.413 §9.3.1.44).
// The zero value means "unset" so that omitting it is explicit rather
// than an accident of Go's zero value — the IE is OPTIONAL, and
// leaving it out lets the gNB apply its own default.
type TNLUsage uint8

const (
	TNLUsageUnset TNLUsage = iota
	TNLUsageUE
	TNLUsageNonUE
	TNLUsageBoth
)

func (u TNLUsage) asn() (genngap.TNLAssociationUsage, bool) {
	switch u {
	case TNLUsageUE:
		return genngap.TNLAssociationUsageUe, true
	case TNLUsageNonUE:
		return genngap.TNLAssociationUsageNonUe, true
	case TNLUsageBoth:
		return genngap.TNLAssociationUsageBoth, true
	default:
		return 0, false
	}
}

// TNLEndpoint is one AMF-side N2 SCTP endpoint offered to gNBs.
type TNLEndpoint struct {
	// IP — the SCTP endpoint address. IPv4 and IPv6 both encode; the
	// bit length distinguishes them (TS 38.414 §5.3).
	IP netip.Addr

	// Usage — optional; TNLUsageUnset omits the IE.
	Usage TNLUsage

	// Weight — TNL Address Weight Factor 0..255 (§9.3.1.45), the share
	// of traffic the gNB should send here relative to the AMF's other
	// endpoints. Only meaningful on the To Add list.
	Weight uint8
}

// AdvertiseTNLAssociations tells every connected gNB to add and/or drop
// N2 endpoints. Returns the number of gNBs the update reached.
//
// Endpoints are advertised, not verified: this AMF is asserting what
// its set's N2 addresses are. A gNB that fails to associate with one
// reports it in the AMF CONFIGURATION UPDATE FAILURE / its own
// procedures — we never assume the association came up.
func (s *Server) AdvertiseTNLAssociations(add, remove []TNLEndpoint) (int, error) {
	if len(add) == 0 && len(remove) == 0 {
		return 0, errors.New("ngap: AdvertiseTNLAssociations: both lists empty")
	}
	if len(add) > maxTNLListLen {
		return 0, fmt.Errorf("ngap: TNL add list has %d entries, max %d",
			len(add), maxTNLListLen)
	}
	if len(remove) > maxTNLListLen {
		return 0, fmt.Errorf("ngap: TNL remove list has %d entries, max %d",
			len(remove), maxTNLListLen)
	}

	pdu, err := encodeAMFConfigurationUpdateTNL(add, remove)
	if err != nil {
		return 0, err
	}
	sent := s.broadcast(pdu)
	s.log.Info("ngap: AMF Configuration Update broadcast (TNL associations)",
		"add", len(add), "remove", len(remove), "gnbs", sent)
	return sent, nil
}

// SetAdvertisedTNLEndpoints records this AMF's additional N2 endpoints,
// offered to every gNB as it completes NG Setup. Call before Run — the
// list is read without a lock afterwards.
func (s *Server) SetAdvertisedTNLEndpoints(eps []TNLEndpoint) {
	s.advertisedTNL = append([]TNLEndpoint(nil), eps...)
}

// advertiseTNLTo offers our extra N2 endpoints to one freshly set-up
// gNB. Broadcasting would be wasteful and confusing: every other gNB
// was told at its own NG Setup, and the list only changes on
// redeployment. Best-effort — a gNB that never learns the extra
// endpoints simply keeps using the one it dialled.
func (s *Server) advertiseTNLTo(conn IncomingConn, stream int) {
	if len(s.advertisedTNL) == 0 {
		return
	}
	pdu, err := encodeAMFConfigurationUpdateTNL(s.advertisedTNL, nil)
	if err != nil {
		s.log.Error("ngap: encode TNL association advertisement failed", "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		s.log.Warn("ngap: TNL association advertisement send failed",
			"peer", conn.RemoteAddr(), "err", err)
		return
	}
	s.log.Info("ngap: advertised additional N2 endpoints to gNB",
		"peer", conn.RemoteAddr(), "endpoints", len(s.advertisedTNL))
}

// encodeAMFConfigurationUpdateTNL builds an AMF CONFIGURATION UPDATE
// carrying only the TNL association lists. Every omitted IE means
// "unchanged" (§8.7.3.2), so this leaves capacity, name, and served
// GUAMIs alone. An empty list is omitted rather than encoded — the
// ASN.1 lower bound is 1, so a zero-length list is not representable.
func encodeAMFConfigurationUpdateTNL(add, remove []TNLEndpoint) ([]byte, error) {
	var ies []genngap.AMFConfigurationUpdateIEsEntry

	if len(add) > 0 {
		items := make(genngap.AMFTNLAssociationToAddList, 0, len(add))
		for _, ep := range add {
			addr, err := transportLayerAddress(ep.IP)
			if err != nil {
				return nil, err
			}
			item := genngap.AMFTNLAssociationToAddItem{
				AMFTNLAssociationAddress: genngap.CPTransportLayerInformation{
					Present:           genngap.CPTransportLayerInformationPresentEndpointIPAddress,
					EndpointIPAddress: &addr,
				},
				TNLAddressWeightFactor: genngap.TNLAddressWeightFactor(ep.Weight),
			}
			if u, ok := ep.Usage.asn(); ok {
				item.TNLAssociationUsage = &u
			}
			items = append(items, item)
		}
		ies = append(ies, genngap.AMFConfigurationUpdateIEsEntry{
			Id: genngap.ProtocolIEID(genngap.IdAMFTNLAssociationToAddList),
			// CRITICALITY ignore — NGAP-PDU-Contents.asn.
			Criticality: genngap.CriticalityIgnore,
			Value: genngap.AMFConfigurationUpdateIEsValue{
				Present:                    genngap.AMFConfigurationUpdateIEsValuePresentAMFTNLAssociationToAddList,
				AMFTNLAssociationToAddList: &items,
			},
		})
	}

	if len(remove) > 0 {
		items := make(genngap.AMFTNLAssociationToRemoveList, 0, len(remove))
		for _, ep := range remove {
			addr, err := transportLayerAddress(ep.IP)
			if err != nil {
				return nil, err
			}
			items = append(items, genngap.AMFTNLAssociationToRemoveItem{
				AMFTNLAssociationAddress: genngap.CPTransportLayerInformation{
					Present:           genngap.CPTransportLayerInformationPresentEndpointIPAddress,
					EndpointIPAddress: &addr,
				},
			})
		}
		ies = append(ies, genngap.AMFConfigurationUpdateIEsEntry{
			Id:          genngap.ProtocolIEID(genngap.IdAMFTNLAssociationToRemoveList),
			Criticality: genngap.CriticalityIgnore,
			Value: genngap.AMFConfigurationUpdateIEsValue{
				Present:                       genngap.AMFConfigurationUpdateIEsValuePresentAMFTNLAssociationToRemoveList,
				AMFTNLAssociationToRemoveList: &items,
			},
		})
	}

	msg := &genngap.AMFConfigurationUpdate{ProtocolIEs: ies}
	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal AMFConfigurationUpdate (TNL): %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: procCodeAMFConfigurationUpdate,
		Criticality:   wire.CriticalityReject, // §9.4 Table 9.4-1
		Value:         inner,
	})
}

// transportLayerAddress renders an IP as the NGAP BIT STRING: 32 bits
// for IPv4, 128 for IPv6 (TS 38.414 §5.3). An IPv4-mapped IPv6 address
// is unmapped first so it encodes as the 32-bit form a gNB expects.
func transportLayerAddress(ip netip.Addr) (genngap.TransportLayerAddress, error) {
	if !ip.IsValid() {
		return genngap.TransportLayerAddress{}, errors.New("ngap: invalid TNL endpoint address")
	}
	ip = ip.Unmap()
	b, err := ip.MarshalBinary()
	if err != nil {
		return genngap.TransportLayerAddress{}, fmt.Errorf("ngap: TNL endpoint %v: %w", ip, err)
	}
	return genngap.TransportLayerAddress(asnruntime.BitString{
		Bytes:     b,
		BitLength: uint64(len(b) * 8),
	}), nil
}
