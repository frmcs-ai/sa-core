// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// amfconfigupdate_test.go — wire pins for the NWDAF-driven Relative
// AMF Capacity: UpdateRelativeCapacity broadcasts an AMF
// CONFIGURATION UPDATE (TS 38.413 §8.7.3.2 / §9.2.6.7) carrying the
// §9.3.1.32 IE to connected gNBs, later NG Setup Responses fold the
// value in, and an unchanged value stays silent (the legacy pin).
package ngap

import (
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// TestUpdateRelativeCapacity_BroadcastsConfigurationUpdate — a
// changed capacity reaches every live gNB association as procedure
// code 0, criticality reject, with exactly the Relative AMF Capacity
// IE; the same value again broadcasts nothing.
func TestUpdateRelativeCapacity_BroadcastsConfigurationUpdate(t *testing.T) {
	s := newTestServer()
	s.relCapacity = 128 // the configured static value
	conn := &capConn{}
	s.rememberGnbConn(conn, 2, &GnbContext{
		GlobalGnbIDHex: "aabbcc",
		SupportedTAs:   []SupportedTAItem{{TAC: []byte{0, 0, 1}}},
	})

	n, err := s.UpdateRelativeCapacity(200)
	if err != nil {
		t.Fatalf("UpdateRelativeCapacity: %v", err)
	}
	if n != 1 || len(conn.sent) != 1 {
		t.Fatalf("broadcast to %d gNBs (%d PDUs), want 1", n, len(conn.sent))
	}

	env, err := wire.Decode(conn.sent[0])
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != procCodeAMFConfigurationUpdate {
		t.Fatalf("envelope = %s/%d, want InitiatingMessage/0", env.Type, env.ProcedureCode)
	}
	if env.Criticality != wire.CriticalityReject {
		t.Fatalf("criticality = %d, want reject (TS 38.413 §9.4 Table 9.4-1)", env.Criticality)
	}
	var msg genngap.AMFConfigurationUpdate
	if err := msg.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode AMFConfigurationUpdate: %v", err)
	}
	var got *genngap.RelativeAMFCapacity
	for i := range msg.ProtocolIEs {
		if int64(msg.ProtocolIEs[i].Id) == int64(genngap.IdRelativeAMFCapacity) {
			got = msg.ProtocolIEs[i].Value.RelativeAMFCapacity
		}
	}
	if got == nil || int64(*got) != 200 {
		t.Fatalf("RelativeAMFCapacity IE = %v, want 200", got)
	}
	if len(msg.ProtocolIEs) != 1 {
		t.Fatalf("%d IEs, want only Relative AMF Capacity (omitted IEs mean unchanged, §8.7.3.2)", len(msg.ProtocolIEs))
	}

	// Same value again — nothing to send (and no error).
	n2, err := s.UpdateRelativeCapacity(200)
	if err != nil || n2 != 0 || len(conn.sent) != 1 {
		t.Fatalf("unchanged capacity re-broadcast: n=%d err=%v pdus=%d", n2, err, len(conn.sent))
	}
}

// TestCurrentIdentity_FoldsLiveCapacity — NG Setup Responses built
// after a capacity update carry the new value; without any update the
// configured value stands (the nil-NWDAF legacy pin).
func TestCurrentIdentity_FoldsLiveCapacity(t *testing.T) {
	s := newTestServer()
	s.identity = AMFIdentity{
		AMFName: "amf-test",
		ServedGUAMIs: []ServedGUAMI{{
			PLMN: []byte{0x00, 0xF1, 0x10}, AMFRegionID: 1, AMFSetID: 1, AMFPointer: 0,
		}},
		PLMNSupportList: []PLMNSupport{{
			PLMN: []byte{0x00, 0xF1, 0x10}, SNSSAIs: []SNSSAI{{SST: 1}},
		}},
		RelativeAMFCapacity: 128,
	}
	s.relCapacity = s.identity.RelativeAMFCapacity

	pin := func(want int64) {
		t.Helper()
		resp, err := buildNGSetupResponse(s.currentIdentity())
		if err != nil {
			t.Fatalf("buildNGSetupResponse: %v", err)
		}
		var got *genngap.RelativeAMFCapacity
		for i := range resp.ProtocolIEs {
			if int64(resp.ProtocolIEs[i].Id) == int64(genngap.IdRelativeAMFCapacity) {
				got = resp.ProtocolIEs[i].Value.RelativeAMFCapacity
			}
		}
		if got == nil || int64(*got) != want {
			t.Fatalf("NG Setup Response capacity = %v, want %d", got, want)
		}
	}
	pin(128) // legacy: no NWDAF, configured value
	if _, err := s.UpdateRelativeCapacity(42); err != nil {
		t.Fatalf("UpdateRelativeCapacity: %v", err)
	}
	pin(42) // future NG Setup Responses carry the derived value
}

func TestBuildNGSetupResponseRejectsUnconfiguredSliceSupport(t *testing.T) {
	id := AMFIdentity{
		AMFName: "amf-test",
		ServedGUAMIs: []ServedGUAMI{{
			PLMN: []byte{0x00, 0xF1, 0x10}, AMFRegionID: 1, AMFSetID: 1,
		}},
		PLMNSupportList: []PLMNSupport{{PLMN: []byte{0x00, 0xF1, 0x10}}},
	}
	if _, err := buildNGSetupResponse(id); err == nil {
		t.Fatal("buildNGSetupResponse accepted a PLMN without configured S-NSSAI support")
	}
}
