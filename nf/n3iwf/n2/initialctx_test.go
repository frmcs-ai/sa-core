// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n2

import (
	"bytes"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	runtime "github.com/makemytechnology/asn1go/pkg/runtime"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// ─── §9.2.2.1 InitialContextSetupRequest decode happy-path ────────

func TestDecodeInitialContextSetupRequest_HappyPath(t *testing.T) {
	knhBytes := bytes.Repeat([]byte{0xA5}, 32)
	pdu := buildICSWith(t, &icsParams{
		AMFUE: 0xDEADBEEF, RANUE: 0x12345678,
		Knh:    knhBytes,
		AppendNAS: []byte("\x7e\x00\x42registration-accept"),
		AppendNSSAI: true,
	})
	got, err := DecodeInitialContextSetupRequest(pdu)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.AMFUENGAPID != 0xDEADBEEF || got.RANUENGAPID != 0x12345678 {
		t.Errorf("UE NGAP IDs mismatch: %+v", got)
	}
	if !bytes.Equal(got.Knh, knhBytes) {
		t.Errorf("Knh corrupted: got %x", got.Knh)
	}
	if got.UESecurityCaps == nil {
		t.Errorf("UESecurityCaps missing")
	}
	if len(got.AllowedNSSAI) != 1 || got.AllowedNSSAI[0].SST != 0x01 {
		t.Errorf("AllowedNSSAI: %+v", got.AllowedNSSAI)
	}
	if !bytes.Equal(got.AllowedNSSAI[0].SD, []byte{0x00, 0x00, 0x01}) {
		t.Errorf("AllowedNSSAI[0].SD = %x, want 00 00 01", got.AllowedNSSAI[0].SD)
	}
	if !bytes.HasPrefix(got.NASPDU, []byte("\x7e\x00\x42")) {
		t.Errorf("NASPDU = %x", got.NASPDU)
	}
}

func TestDecodeInitialContextSetupRequest_RejectsWrongProcCode(t *testing.T) {
	pdu, err := EncodeNGSetupRequest(testCfg())
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if _, err := DecodeInitialContextSetupRequest(pdu); err == nil {
		t.Errorf("expected error on wrong procedureCode")
	}
}

// ─── §9.2.2.2 InitialContextSetupResponse round-trip ──────────────

func TestEncodeInitialContextSetupResponse_RoundTrip(t *testing.T) {
	pdu, err := EncodeInitialContextSetupResponse(0xDEADBEEF, 0x12345678)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Type != wire.SuccessfulOutcome {
		t.Errorf("envelope type = %s, want SuccessfulOutcome", env.Type)
	}
	if env.ProcedureCode != ProcCodeInitialContextSetup {
		t.Errorf("procedureCode = %d, want %d", env.ProcedureCode, ProcCodeInitialContextSetup)
	}
	got := &genngap.InitialContextSetupResponse{}
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("response decode: %v", err)
	}
	var amf, ran bool
	for _, ie := range got.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if uint64(*ie.Value.AMFUENGAPID) != 0xDEADBEEF {
				t.Errorf("AMF-UE-NGAP-ID echo mismatch")
			}
			amf = true
		case int64(genngap.IdRANUENGAPID):
			if uint32(*ie.Value.RANUENGAPID) != 0x12345678 {
				t.Errorf("RAN-UE-NGAP-ID echo mismatch")
			}
			ran = true
		}
	}
	if !(amf && ran) {
		t.Errorf("missing mandatory IE echo")
	}
}

// ─── helpers ─────────────────────────────────────────────────────

type icsParams struct {
	AMFUE       uint64
	RANUE       uint32
	Knh         []byte
	AppendNAS   []byte
	AppendNSSAI bool
}

// buildICSWith synthesises an InitialContextSetupRequest envelope by
// driving the same generated codec the AMF uses, so we test our
// decoder against bytes that represent what an AMF would actually
// emit.
func buildICSWith(t *testing.T, p *icsParams) []byte {
	t.Helper()
	amf := genngap.AMFUENGAPID(p.AMFUE)
	ran := genngap.RANUENGAPID(p.RANUE)
	guami := genngap.GUAMI{
		PLMNIdentity: genngap.PLMNIdentity{0x09, 0xF1, 0x07},
		AMFRegionID:  genngap.AMFRegionID(runtime.BitString{Bytes: []byte{0x42}, BitLength: 8}),
		AMFSetID:     genngap.AMFSetID(runtime.BitString{Bytes: []byte{0x10, 0x00}, BitLength: 10}),
		AMFPointer:   genngap.AMFPointer(runtime.BitString{Bytes: []byte{0x04}, BitLength: 6}),
	}
	caps := genngap.UESecurityCapabilities{
		NRencryptionAlgorithms:             genngap.NRencryptionAlgorithms(runtime.BitString{Bytes: []byte{0x80, 0x00}, BitLength: 16}),
		NRintegrityProtectionAlgorithms:    genngap.NRintegrityProtectionAlgorithms(runtime.BitString{Bytes: []byte{0x80, 0x00}, BitLength: 16}),
		EUTRAencryptionAlgorithms:          genngap.EUTRAencryptionAlgorithms(runtime.BitString{Bytes: []byte{0x00, 0x00}, BitLength: 16}),
		EUTRAintegrityProtectionAlgorithms: genngap.EUTRAintegrityProtectionAlgorithms(runtime.BitString{Bytes: []byte{0x00, 0x00}, BitLength: 16}),
	}
	knhBitLen := uint64(len(p.Knh) * 8)
	if knhBitLen == 0 {
		knhBitLen = 256
	}
	sk := genngap.SecurityKey(runtime.BitString{
		Bytes:     append([]byte(nil), p.Knh...),
		BitLength: knhBitLen,
	})

	req := &genngap.InitialContextSetupRequest{
		ProtocolIEs: []genngap.InitialContextSetupRequestIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialContextSetupRequestIEsValue{
					Present:     genngap.InitialContextSetupRequestIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &amf,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialContextSetupRequestIEsValue{
					Present:     genngap.InitialContextSetupRequestIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ran,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdGUAMI),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialContextSetupRequestIEsValue{
					Present: genngap.InitialContextSetupRequestIEsValuePresentGUAMI,
					GUAMI:   &guami,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdUESecurityCapabilities),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialContextSetupRequestIEsValue{
					Present:                genngap.InitialContextSetupRequestIEsValuePresentUESecurityCapabilities,
					UESecurityCapabilities: &caps,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdSecurityKey),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialContextSetupRequestIEsValue{
					Present:     genngap.InitialContextSetupRequestIEsValuePresentSecurityKey,
					SecurityKey: &sk,
				},
			},
		},
	}
	if p.AppendNSSAI {
		nssai := genngap.AllowedNSSAI{
			{SNSSAI: genngap.SNSSAI{
				SST: genngap.SST{0x01},
				SD:  ptrSD(genngap.SD([]byte{0x00, 0x00, 0x01})),
			}},
		}
		req.ProtocolIEs = append(req.ProtocolIEs, genngap.InitialContextSetupRequestIEsEntry{
			Id:          genngap.ProtocolIEID(genngap.IdAllowedNSSAI),
			Criticality: genngap.CriticalityReject,
			Value: genngap.InitialContextSetupRequestIEsValue{
				Present:      genngap.InitialContextSetupRequestIEsValuePresentAllowedNSSAI,
				AllowedNSSAI: &nssai,
			},
		})
	}
	if len(p.AppendNAS) > 0 {
		nas := genngap.NASPDU(append([]byte(nil), p.AppendNAS...))
		req.ProtocolIEs = append(req.ProtocolIEs, genngap.InitialContextSetupRequestIEsEntry{
			Id:          genngap.ProtocolIEID(genngap.IdNASPDU),
			Criticality: genngap.CriticalityIgnore,
			Value: genngap.InitialContextSetupRequestIEsValue{
				Present: genngap.InitialContextSetupRequestIEsValuePresentNASPDU,
				NASPDU:  &nas,
			},
		})
	}

	inner, err := req.MarshalAPER()
	if err != nil {
		t.Fatalf("ICS encode: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: ProcCodeInitialContextSetup,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("envelope encode: %v", err)
	}
	return pdu
}

func ptrSD(s genngap.SD) *genngap.SD { return &s }
