// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"net/netip"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

func decodeConfigUpdate(t *testing.T, pdu []byte) genngap.AMFConfigurationUpdate {
	t.Helper()
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("wire.Decode: %v", err)
	}
	if env.Type != wire.InitiatingMessage {
		t.Fatalf("envelope type = %v, want InitiatingMessage", env.Type)
	}
	if env.ProcedureCode != procCodeAMFConfigurationUpdate {
		t.Fatalf("procedureCode = %d, want %d",
			env.ProcedureCode, procCodeAMFConfigurationUpdate)
	}
	var msg genngap.AMFConfigurationUpdate
	if err := msg.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("UnmarshalAPER: %v", err)
	}
	return msg
}

func TestEncodeTNLAddAndRemoveRoundTrip(t *testing.T) {
	add := []TNLEndpoint{
		{IP: netip.MustParseAddr("10.20.30.40"), Usage: TNLUsageBoth, Weight: 200},
		{IP: netip.MustParseAddr("2001:db8::5"), Usage: TNLUsageNonUE, Weight: 10},
	}
	remove := []TNLEndpoint{{IP: netip.MustParseAddr("10.20.30.9")}}

	pdu, err := encodeAMFConfigurationUpdateTNL(add, remove)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	msg := decodeConfigUpdate(t, pdu)

	var gotAdd, gotRemove bool
	for i := range msg.ProtocolIEs {
		ie := &msg.ProtocolIEs[i]
		// Both list IEs are CRITICALITY ignore per NGAP-PDU-Contents.asn,
		// so a gNB without the feature drops the IE, not the message.
		if ie.Criticality != genngap.CriticalityIgnore {
			t.Errorf("IE %d criticality = %v, want ignore", ie.Id, ie.Criticality)
		}
		switch int64(ie.Id) {
		case int64(genngap.IdAMFTNLAssociationToAddList):
			gotAdd = true
			list := *ie.Value.AMFTNLAssociationToAddList
			if len(list) != 2 {
				t.Fatalf("add list len = %d, want 2", len(list))
			}
			// IPv4 encodes as 32 bits, IPv6 as 128 (TS 38.414 §5.3).
			if bl := (*list[0].AMFTNLAssociationAddress.EndpointIPAddress).BitLength; bl != 32 {
				t.Errorf("IPv4 endpoint bit length = %d, want 32", bl)
			}
			if bl := (*list[1].AMFTNLAssociationAddress.EndpointIPAddress).BitLength; bl != 128 {
				t.Errorf("IPv6 endpoint bit length = %d, want 128", bl)
			}
			if got := int64(list[0].TNLAddressWeightFactor); got != 200 {
				t.Errorf("weight = %d, want 200", got)
			}
			if list[0].TNLAssociationUsage == nil ||
				*list[0].TNLAssociationUsage != genngap.TNLAssociationUsageBoth {
				t.Errorf("usage = %v, want both", list[0].TNLAssociationUsage)
			}
		case int64(genngap.IdAMFTNLAssociationToRemoveList):
			gotRemove = true
			if list := *ie.Value.AMFTNLAssociationToRemoveList; len(list) != 1 {
				t.Fatalf("remove list len = %d, want 1", len(list))
			}
		case int64(genngap.IdRelativeAMFCapacity):
			// Every omitted IE means "unchanged" (§8.7.3.2). A TNL-only
			// update must not silently restate capacity.
			t.Error("TNL-only update must not carry Relative AMF Capacity")
		}
	}
	if !gotAdd || !gotRemove {
		t.Fatalf("missing lists: add=%v remove=%v", gotAdd, gotRemove)
	}
}

// TestEncodeTNLOmitsEmptyList pins that an absent list is omitted, not
// encoded empty: the ASN.1 lower bound is 1, so a zero-length list is
// not representable and would be a malformed PDU.
func TestEncodeTNLOmitsEmptyList(t *testing.T) {
	pdu, err := encodeAMFConfigurationUpdateTNL(
		[]TNLEndpoint{{IP: netip.MustParseAddr("10.0.0.1"), Weight: 1}}, nil)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	msg := decodeConfigUpdate(t, pdu)
	if len(msg.ProtocolIEs) != 1 {
		t.Fatalf("IE count = %d, want 1 (remove list must be omitted)",
			len(msg.ProtocolIEs))
	}
	if int64(msg.ProtocolIEs[0].Id) != int64(genngap.IdAMFTNLAssociationToAddList) {
		t.Fatalf("IE = %d, want the add list", msg.ProtocolIEs[0].Id)
	}
}

// TestTNLUsageUnsetOmitsIE: the zero value must mean "omit the optional
// IE", not "usage = ue" (which is ASN.1 value 0).
func TestTNLUsageUnsetOmitsIE(t *testing.T) {
	pdu, err := encodeAMFConfigurationUpdateTNL(
		[]TNLEndpoint{{IP: netip.MustParseAddr("10.0.0.1"), Weight: 5}}, nil)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	msg := decodeConfigUpdate(t, pdu)
	list := *msg.ProtocolIEs[0].Value.AMFTNLAssociationToAddList
	if list[0].TNLAssociationUsage != nil {
		t.Fatalf("usage = %v, want absent", *list[0].TNLAssociationUsage)
	}
}

func TestAdvertiseTNLAssociationsRejectsBadInput(t *testing.T) {
	s := &Server{}
	if _, err := s.AdvertiseTNLAssociations(nil, nil); err == nil {
		t.Error("both lists empty: want error")
	}
	tooMany := make([]TNLEndpoint, maxTNLListLen+1)
	for i := range tooMany {
		tooMany[i] = TNLEndpoint{IP: netip.MustParseAddr("10.0.0.1")}
	}
	if _, err := s.AdvertiseTNLAssociations(tooMany, nil); err == nil {
		t.Errorf("add list of %d: want error (max %d)", len(tooMany), maxTNLListLen)
	}
	if _, err := s.AdvertiseTNLAssociations(nil, tooMany); err == nil {
		t.Errorf("remove list of %d: want error (max %d)", len(tooMany), maxTNLListLen)
	}
}

func TestTransportLayerAddressUnmapsIPv4(t *testing.T) {
	// An IPv4-mapped IPv6 address must encode as the 32-bit IPv4 form a
	// gNB expects, not as 128 bits of ::ffff:a00:1.
	addr, err := transportLayerAddress(netip.MustParseAddr("::ffff:10.0.0.1"))
	if err != nil {
		t.Fatalf("transportLayerAddress: %v", err)
	}
	if addr.BitLength != 32 {
		t.Fatalf("bit length = %d, want 32", addr.BitLength)
	}
	if _, err := transportLayerAddress(netip.Addr{}); err == nil {
		t.Error("zero Addr: want error")
	}
}
