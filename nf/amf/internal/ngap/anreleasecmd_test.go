// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// anreleasecmd_test.go — wire pin for the AMF-initiated AN release's
// UE CONTEXT RELEASE COMMAND (TS 23.502 §4.2.6 step 1 alternative,
// TS 38.413 §9.2.2.5): the gmm.ANReleaseSignaller implementation on
// *Server resolves the serving gNB by GlobalGnbIDHex and emits the
// command with cause nas/unspecified.
package ngap

import (
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

func TestSendANReleaseCommand_WirePin(t *testing.T) {
	s := newTestServer()
	gnb := &hoConn{addr: "serving-gnb:1"}
	s.rememberGnb(gnb.addr, "aabbcc00")
	s.rememberGnbConn(gnb, 1, &GnbContext{GlobalGnbIDHex: "aabbcc00"})

	if err := s.SendANReleaseCommand("aabbcc00", 42, 7); err != nil {
		t.Fatalf("SendANReleaseCommand: %v", err)
	}
	env := gnb.lastEnvelope(t)
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != procCodeUEContextRelease {
		t.Fatalf("got %s code %d, want UEContextReleaseCommand", env.Type, env.ProcedureCode)
	}
	var cmd genngap.UEContextReleaseCommand
	if err := cmd.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode UEContextReleaseCommand: %v", err)
	}
	for i := range cmd.ProtocolIEs {
		ie := &cmd.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdUENGAPIDs):
			pair := ie.Value.UENGAPIDs.UENGAPIDPair
			if pair == nil || int64(pair.AMFUENGAPID) != 42 || int64(pair.RANUENGAPID) != 7 {
				t.Fatalf("UE-NGAP-IDs = %+v", pair)
			}
		case int64(genngap.IdCause):
			if ie.Value.Cause.Nas == nil || *ie.Value.Cause.Nas != genngap.CauseNasUnspecified {
				t.Fatalf("cause = %+v, want nas/unspecified", ie.Value.Cause)
			}
		}
	}

	// Unknown gNB — no association, explicit error (the guard timer
	// closes the release locally).
	if err := s.SendANReleaseCommand("00000000", 42, 7); err == nil {
		t.Fatalf("send to an unknown gNB succeeded")
	}
}
