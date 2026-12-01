package ngap

import (
	"bytes"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

func TestEncodeInitialContextSetupRequestMandatoryIEs(t *testing.T) {
	s := &Server{identity: AMFIdentity{ServedGUAMIs: []ServedGUAMI{{
		PLMN: []byte{0x00, 0xF1, 0x10}, AMFRegionID: 1, AMFSetID: 1, AMFPointer: 0,
	}}}}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	out := &gmm.Outcome{
		Kind:                        gmm.OutcomeInitialContextSetup,
		AMFUENGAPID:                 101,
		RANUENGAPID:                 202,
		NASPDU:                      []byte{0x7e, 0x02, 1, 2, 3, 4, 0},
		KgNB:                        key,
		UESecurityCapability:        []byte{0xE0, 0x60, 0x60, 0x20},
		AllowedNSSAI:                []gmm.NssfSnssai{{SST: 1, SD: "000001"}},
		UEAggregateMaximumBitRateUL: 100_000_000,
		UEAggregateMaximumBitRateDL: 100_000_000,
	}
	pdu, err := s.encodeInitialContextSetupRequest(out)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("wire decode: %v", err)
	}
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != procCodeInitialContextSetup {
		t.Fatalf("envelope = type %v procedure %d", env.Type, env.ProcedureCode)
	}
	var got genngap.InitialContextSetupRequest
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode InitialContextSetupRequest: %v", err)
	}
	seen := make(map[int64]bool)
	for i := range got.ProtocolIEs {
		ie := &got.ProtocolIEs[i]
		seen[int64(ie.Id)] = true
		if int64(ie.Id) == int64(genngap.IdSecurityKey) {
			if ie.Value.SecurityKey == nil || !bytes.Equal(ie.Value.SecurityKey.Bytes, key) || ie.Value.SecurityKey.BitLength != 256 {
				t.Fatalf("Security Key = %+v", ie.Value.SecurityKey)
			}
		}
		if int64(ie.Id) == int64(genngap.IdUESecurityCapabilities) {
			caps := ie.Value.UESecurityCapabilities
			if caps == nil || !bytes.Equal(caps.NRencryptionAlgorithms.Bytes, []byte{0xC0, 0}) ||
				!bytes.Equal(caps.NRintegrityProtectionAlgorithms.Bytes, []byte{0xC0, 0}) ||
				!bytes.Equal(caps.EUTRAencryptionAlgorithms.Bytes, []byte{0xC0, 0}) ||
				!bytes.Equal(caps.EUTRAintegrityProtectionAlgorithms.Bytes, []byte{0x40, 0}) {
				t.Fatalf("UE Security Capabilities = %+v", caps)
			}
		}
	}
	for _, id := range []int64{
		int64(genngap.IdAMFUENGAPID), int64(genngap.IdRANUENGAPID),
		int64(genngap.IdUEAggregateMaximumBitRate), int64(genngap.IdGUAMI),
		int64(genngap.IdAllowedNSSAI), int64(genngap.IdUESecurityCapabilities),
		int64(genngap.IdSecurityKey), int64(genngap.IdNASPDU),
	} {
		if !seen[id] {
			t.Fatalf("mandatory/required test IE id %d missing", id)
		}
	}
}

func TestEncodeInitialContextSetupRequestFailsClosed(t *testing.T) {
	s := &Server{identity: AMFIdentity{ServedGUAMIs: []ServedGUAMI{{PLMN: []byte{0, 0, 1}}}}}
	if _, err := s.encodeInitialContextSetupRequest(&gmm.Outcome{Kind: gmm.OutcomeInitialContextSetup}); err == nil {
		t.Fatal("incomplete Initial Context Setup encoded")
	}
}
