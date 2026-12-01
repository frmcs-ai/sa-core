// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n2

import (
	"bytes"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// ─── §9.2.6.1 envelope shape ──────────────────────────────────────

func TestEncodeNGSetupRequest_EnvelopeShape(t *testing.T) {
	pdu, err := EncodeNGSetupRequest(testCfg())
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Type != wire.InitiatingMessage {
		t.Errorf("envelope type = %s, want InitiatingMessage (TS 38.413 §9.3.4.1)", env.Type)
	}
	if env.ProcedureCode != ProcCodeNGSetup {
		t.Errorf("procedureCode = %d, want %d (NG Setup, TS 38.413 §9.3.4)",
			env.ProcedureCode, ProcCodeNGSetup)
	}
	// CriticalityReject per §9.2.6.1 (NG Setup is reject on the
	// NGAP-ELEMENTARY-PROCEDURE table).
	if env.Criticality != wire.CriticalityReject {
		t.Errorf("envelope criticality = %d, want reject", env.Criticality)
	}
}

// ─── round-trip through the AMF-side decoder ──────────────────────

func TestEncodeNGSetupRequest_RoundTripsThroughAMFDecoder(t *testing.T) {
	pdu, err := EncodeNGSetupRequest(testCfg())
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("envelope decode: %v", err)
	}
	got := &genngap.NGSetupRequest{}
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("NGSetupRequest APER decode: %v", err)
	}

	// Walk IEs and verify GlobalRANNodeID is the N3IWF branch.
	var sawN3IWF, sawTAC, sawDRX bool
	for _, ie := range got.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdGlobalRANNodeID):
			if ie.Value.GlobalRANNodeID == nil ||
				ie.Value.GlobalRANNodeID.Present != genngap.GlobalRANNodeIDPresentGlobalN3IWFID {
				t.Errorf("GlobalRANNodeID present = %d, want %d (GlobalN3IWFID, TS 38.413 §9.3.1.5)",
					ie.Value.GlobalRANNodeID.Present, genngap.GlobalRANNodeIDPresentGlobalN3IWFID)
			} else {
				gn := ie.Value.GlobalRANNodeID.GlobalN3IWFID
				if !bytes.Equal([]byte(gn.PLMNIdentity), []byte{0x09, 0xF1, 0x07}) {
					t.Errorf("PLMNIdentity = %x, want 09 F1 07", []byte(gn.PLMNIdentity))
				}
				if gn.N3IWFID.Present != genngap.N3IWFIDPresentN3IWFID {
					t.Errorf("N3IWFID variant = %d, want N3IWFID (1)", gn.N3IWFID.Present)
				}
				if got, want := gn.N3IWFID.N3IWFID.BitLength, uint64(16); got != want {
					t.Errorf("N3IWFID bitLength = %d, want 16", got)
				}
				if !bytes.Equal(gn.N3IWFID.N3IWFID.Bytes, []byte{0x12, 0x34}) {
					t.Errorf("N3IWFID bytes = %x, want 12 34", gn.N3IWFID.N3IWFID.Bytes)
				}
				sawN3IWF = true
			}
		case int64(genngap.IdSupportedTAList):
			if ie.Value.SupportedTAList == nil || len(*ie.Value.SupportedTAList) != 1 {
				t.Errorf("SupportedTAList not 1 item")
			} else {
				it := (*ie.Value.SupportedTAList)[0]
				if !bytes.Equal([]byte(it.TAC), []byte{0x00, 0x00, 0x01}) {
					t.Errorf("TAC = %x, want 00 00 01", []byte(it.TAC))
				}
				if len(it.BroadcastPLMNList) != 1 {
					t.Errorf("BroadcastPLMNList not 1 entry")
				} else if len(it.BroadcastPLMNList[0].TAISliceSupportList) != 1 {
					t.Errorf("TAISliceSupportList not 1 slice")
				}
				sawTAC = true
			}
		case int64(genngap.IdDefaultPagingDRX):
			sawDRX = true
		}
	}
	if !sawN3IWF || !sawTAC || !sawDRX {
		t.Errorf("missing mandatory IE: N3IWF=%v TAC=%v DRX=%v (TS 38.413 §9.2.6.1)",
			sawN3IWF, sawTAC, sawDRX)
	}
}

// ─── input validation ────────────────────────────────────────────

func TestEncodeNGSetupRequest_RejectsBadPLMN(t *testing.T) {
	c := testCfg()
	c.PLMNID = []byte{0x09, 0xF1} // 2 octets, not 3
	if _, err := EncodeNGSetupRequest(c); err == nil {
		t.Errorf("expected error for non-3-octet PLMN-Id (TS 23.003 §2.3)")
	}
}

func TestEncodeNGSetupRequest_RejectsEmptyTAC(t *testing.T) {
	c := testCfg()
	c.TACs = nil
	if _, err := EncodeNGSetupRequest(c); err == nil {
		t.Errorf("expected error for empty TAC list (TS 38.413 §9.2.6.1)")
	}
}

func TestEncodeNGSetupRequest_RejectsBadTACLen(t *testing.T) {
	c := testCfg()
	c.TACs = [][]byte{{0x01, 0x02}} // 2 octets, must be 3
	if _, err := EncodeNGSetupRequest(c); err == nil {
		t.Errorf("expected error for non-3-octet TAC (TS 38.413 §9.3.3.10)")
	}
}

func TestEncodeNGSetupRequest_RejectsEmptySNSSAI(t *testing.T) {
	c := testCfg()
	c.SupportedSNSSAIs = nil
	if _, err := EncodeNGSetupRequest(c); err == nil {
		t.Errorf("expected error for empty S-NSSAI list (TS 38.413 §9.2.6.1)")
	}
}

// ─── helpers ─────────────────────────────────────────────────────

func testCfg() *NGSetupConfig {
	return &NGSetupConfig{
		PLMNID:           []byte{0x09, 0xF1, 0x07}, // MCC=901, MNC=70
		N3IWFID:          0x1234,
		Name:             "n3iwf-test-1",
		TACs:             [][]byte{{0x00, 0x00, 0x01}},
		SupportedSNSSAIs: []SNSSAI{{SST: 0x01, SD: []byte{0x00, 0x00, 0x01}}},
	}
}
