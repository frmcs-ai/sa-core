// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n2

import (
	"bytes"
	"net"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// ─── §9.2.5.3 InitialUEMessage round-trip ─────────────────────────

func TestEncodeInitialUEMessage_RoundTrip(t *testing.T) {
	nas := []byte("\x7e\x00\x41\x79\x00fake-registration-request")
	pdu, err := EncodeInitialUEMessage(&InitialUEMessageConfig{
		RANUENGAPID: 0x12345678,
		NASPDU:      nas,
		UEOuterIP:   net.ParseIP("198.51.100.7"),
		UEOuterPort: 4500,
		PLMNID:      []byte{0x09, 0xF1, 0x07},
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("envelope decode: %v", err)
	}
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != ProcCodeInitialUEMessage {
		t.Errorf("envelope type=%s pc=%d, want Initiating/15", env.Type, env.ProcedureCode)
	}

	got := &genngap.InitialUEMessage{}
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("InitialUEMessage decode: %v", err)
	}
	var sawRAN, sawNAS, sawULI, sawCause, sawPLMN bool
	for _, ie := range got.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID == nil || uint32(*ie.Value.RANUENGAPID) != 0x12345678 {
				t.Errorf("RANUENGAPID mismatch: %v", ie.Value.RANUENGAPID)
			}
			sawRAN = true
		case int64(genngap.IdNASPDU):
			if ie.Value.NASPDU == nil || !bytes.Equal([]byte(*ie.Value.NASPDU), nas) {
				t.Errorf("NASPDU mismatch")
			}
			sawNAS = true
		case int64(genngap.IdUserLocationInformation):
			uli := ie.Value.UserLocationInformation
			if uli == nil || uli.Present != genngap.UserLocationInformationPresentUserLocationInformationN3IWFWithPortNumber {
				t.Errorf("ULI not N3IWFWithPortNumber variant")
				continue
			}
			n3 := uli.UserLocationInformationN3IWFWithPortNumber
			want := []byte{198, 51, 100, 7}
			if !bytes.Equal(n3.IPAddress.Bytes, want) || n3.IPAddress.BitLength != 32 {
				t.Errorf("ULI IP = %x/%d, want %x/32", n3.IPAddress.Bytes, n3.IPAddress.BitLength, want)
			}
			if !bytes.Equal([]byte(n3.PortNumber), []byte{0x11, 0x94}) { // 4500 = 0x1194
				t.Errorf("ULI port = %x, want 11 94 (4500)", []byte(n3.PortNumber))
			}
			sawULI = true
		case int64(genngap.IdRRCEstablishmentCause):
			if ie.Value.RRCEstablishmentCause == nil ||
				*ie.Value.RRCEstablishmentCause != genngap.RRCEstablishmentCauseMoSignalling {
				t.Errorf("RRCEstablishmentCause = %v, want mo-Signalling", ie.Value.RRCEstablishmentCause)
			}
			sawCause = true
		case int64(genngap.IdSelectedPLMNIdentity):
			if ie.Value.PLMNIdentity == nil || !bytes.Equal([]byte(*ie.Value.PLMNIdentity), []byte{0x09, 0xF1, 0x07}) {
				t.Errorf("PLMNIdentity mismatch: %x", ie.Value.PLMNIdentity)
			}
			sawPLMN = true
		}
	}
	if !sawRAN || !sawNAS || !sawULI || !sawCause || !sawPLMN {
		t.Errorf("missing IE: ran=%v nas=%v uli=%v cause=%v plmn=%v (TS 38.413 §9.2.5.3)",
			sawRAN, sawNAS, sawULI, sawCause, sawPLMN)
	}
}

func TestEncodeInitialUEMessage_IPv6(t *testing.T) {
	pdu, err := EncodeInitialUEMessage(&InitialUEMessageConfig{
		RANUENGAPID: 1,
		NASPDU:      []byte("\x7e\x00\x41"),
		UEOuterIP:   net.ParseIP("2001:db8::1"),
		UEOuterPort: 4500,
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, _ := wire.Decode(pdu)
	got := &genngap.InitialUEMessage{}
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, ie := range got.ProtocolIEs {
		if int64(ie.Id) != int64(genngap.IdUserLocationInformation) {
			continue
		}
		n3 := ie.Value.UserLocationInformation.UserLocationInformationN3IWFWithPortNumber
		if n3.IPAddress.BitLength != 128 {
			t.Errorf("IPv6 ULI bitLen = %d, want 128", n3.IPAddress.BitLength)
		}
	}
}

func TestEncodeInitialUEMessage_RejectsEmptyNAS(t *testing.T) {
	if _, err := EncodeInitialUEMessage(&InitialUEMessageConfig{
		RANUENGAPID: 1,
		UEOuterIP:   net.ParseIP("127.0.0.1"),
	}); err == nil {
		t.Errorf("expected error for empty NAS-PDU")
	}
}

func TestEncodeInitialUEMessage_RejectsBadIP(t *testing.T) {
	if _, err := EncodeInitialUEMessage(&InitialUEMessageConfig{
		RANUENGAPID: 1,
		NASPDU:      []byte{0x7e, 0x00},
		UEOuterIP:   nil,
	}); err == nil {
		t.Errorf("expected error for nil UE outer IP")
	}
}

// ─── §9.2.5.1 UplinkNASTransport round-trip ──────────────────────

func TestEncodeUplinkNASTransport_RoundTrip(t *testing.T) {
	nas := []byte("\x7e\x00\x4ehello-uplink")
	pdu, err := EncodeUplinkNASTransport(0xCDEF12345, 0x12345678,
		nas, net.ParseIP("198.51.100.7"), 4500)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("envelope decode: %v", err)
	}
	if env.ProcedureCode != ProcCodeUplinkNASTransport {
		t.Errorf("procCode = %d, want %d (UL NAS Transport)", env.ProcedureCode, ProcCodeUplinkNASTransport)
	}
	got := &genngap.UplinkNASTransport{}
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("UplinkNASTransport decode: %v", err)
	}
	var amf, ran, n, u bool
	for _, ie := range got.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID == nil || uint64(*ie.Value.AMFUENGAPID) != 0xCDEF12345 {
				t.Errorf("AMF-UE-NGAP-ID mismatch")
			}
			amf = true
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID == nil || uint32(*ie.Value.RANUENGAPID) != 0x12345678 {
				t.Errorf("RAN-UE-NGAP-ID mismatch")
			}
			ran = true
		case int64(genngap.IdNASPDU):
			if ie.Value.NASPDU == nil || !bytes.Equal([]byte(*ie.Value.NASPDU), nas) {
				t.Errorf("NAS PDU mismatch")
			}
			n = true
		case int64(genngap.IdUserLocationInformation):
			u = true
		}
	}
	if !(amf && ran && n && u) {
		t.Errorf("missing mandatory IE (TS 38.413 §9.2.5.1)")
	}
}

// ─── §9.2.5.2 DownlinkNASTransport decode ────────────────────────

func TestDecodeDownlinkNASTransport_HappyPath(t *testing.T) {
	// Build a DownlinkNASTransport from the AMF side, then decode it
	// with our N3IWF-side decoder. We synthesise the AMF wire bytes
	// directly via the generated codec so we don't depend on the
	// AMF dispatcher.
	amfID := genngap.AMFUENGAPID(0xDEADBEEF)
	ranID := genngap.RANUENGAPID(0x12345678)
	nas := genngap.NASPDU([]byte("\x7e\x00\x55hello-downlink"))
	dl := &genngap.DownlinkNASTransport{
		ProtocolIEs: []genngap.DownlinkNASTransportIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present:     genngap.DownlinkNASTransportIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &amfID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present:     genngap.DownlinkNASTransportIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ranID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdNASPDU),
				Criticality: genngap.CriticalityReject,
				Value: genngap.DownlinkNASTransportIEsValue{
					Present: genngap.DownlinkNASTransportIEsValuePresentNASPDU,
					NASPDU:  &nas,
				},
			},
		},
	}
	inner, err := dl.MarshalAPER()
	if err != nil {
		t.Fatalf("AMF DL NAS encode: %v", err)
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

	out, err := DecodeDownlinkNASTransport(pdu)
	if err != nil {
		t.Fatalf("DecodeDownlinkNASTransport: %v", err)
	}
	if out.AMFUENGAPID != 0xDEADBEEF {
		t.Errorf("AMF-UE-NGAP-ID = %x, want DEADBEEF", out.AMFUENGAPID)
	}
	if out.RANUENGAPID != 0x12345678 {
		t.Errorf("RAN-UE-NGAP-ID = %x, want 12345678", out.RANUENGAPID)
	}
	if !bytes.Equal(out.NASPDU, []byte(nas)) {
		t.Errorf("NAS PDU mismatch")
	}
}

func TestDecodeDownlinkNASTransport_RejectsWrongProcCode(t *testing.T) {
	// NGSetupRequest envelope (proc code 21) — wrong type for the
	// DL NAS decoder.
	pdu, err := EncodeNGSetupRequest(testCfg())
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if _, err := DecodeDownlinkNASTransport(pdu); err == nil {
		t.Errorf("expected error on wrong procedureCode")
	}
}
