// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n2

import (
	"bytes"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/internal/logger"
)

// ─── §9.2.2.4 UE Context Release Request — wire-image pins ─────────
//
// Byte-exact pins per cause so an accidental codec/envelope change
// (extension bits, criticality placement, enum widths) shows up as a
// diff, not as an interop mystery at the AMF. Layout of the leading
// envelope octets: 00=InitiatingMessage, 2a=procedureCode 42
// (id-UEContextReleaseRequest), 40=criticality ignore (TS 38.413 §9.4).

func TestEncodeUEContextReleaseRequest_WireImage(t *testing.T) {
	cases := []struct {
		name  string
		cause int64
		psis  []int64
		want  string
	}{
		{
			// Dead-peer paths: cause radio-connection-with-ue-lost (21).
			name:  "radio-connection-with-ue-lost",
			cause: CauseRadioConnectionWithUELost,
			want:  "002a401b000003000a000560deadbeef00550005c012345678000f40020540",
		},
		{
			// Peer-initiated IKE delete: release-due-to-ngran-generated-reason (3).
			name:  "release-due-to-ngran-generated-reason",
			cause: CauseReleaseDueToNgranGeneratedReason,
			want:  "002a401b000003000a000560deadbeef00550005c012345678000f400200c0",
		},
		{
			// With the optional PDU Session Resource List (PSI 5).
			name:  "with-pdu-session-list",
			cause: CauseRadioConnectionWithUELost,
			psis:  []int64{5},
			want:  "002a4022000004000a000560deadbeef00550005c01234567800850003000005000f40020540",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pdu, err := EncodeUEContextReleaseRequest(0xDEADBEEF, 0x12345678, tc.cause, tc.psis)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if got := hex.EncodeToString(pdu); got != tc.want {
				t.Errorf("wire image drifted (TS 38.413 §9.2.2.4)\n got=%s\nwant=%s", got, tc.want)
			}
		})
	}
}

func TestEncodeUEContextReleaseRequest_RoundTrip(t *testing.T) {
	pdu, err := EncodeUEContextReleaseRequest(0xDEADBEEF, 0x12345678,
		CauseRadioConnectionWithUELost, []int64{5, 9})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("envelope decode: %v", err)
	}
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != ProcCodeUEContextReleaseRequest {
		t.Errorf("envelope type=%s pc=%d, want Initiating/42", env.Type, env.ProcedureCode)
	}
	got := &genngap.UEContextReleaseRequest{}
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("UEContextReleaseRequest decode: %v", err)
	}
	var sawAMF, sawRAN, sawList, sawCause bool
	for _, ie := range got.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID == nil || uint64(*ie.Value.AMFUENGAPID) != 0xDEADBEEF {
				t.Errorf("AMF-UE-NGAP-ID mismatch: %v", ie.Value.AMFUENGAPID)
			}
			sawAMF = true
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID == nil || uint32(*ie.Value.RANUENGAPID) != 0x12345678 {
				t.Errorf("RAN-UE-NGAP-ID mismatch: %v", ie.Value.RANUENGAPID)
			}
			sawRAN = true
		case int64(genngap.IdPDUSessionResourceListCxtRelReq):
			list := ie.Value.PDUSessionResourceListCxtRelReq
			if list == nil || len(*list) != 2 ||
				(*list)[0].PDUSessionID != 5 || (*list)[1].PDUSessionID != 9 {
				t.Errorf("PDU Session Resource List mismatch: %+v", list)
			}
			sawList = true
		case int64(genngap.IdCause):
			c := ie.Value.Cause
			if c == nil || c.Present != genngap.CausePresentRadioNetwork ||
				c.RadioNetwork == nil ||
				*c.RadioNetwork != genngap.CauseRadioNetworkRadioConnectionWithUeLost {
				t.Errorf("Cause mismatch: %+v", c)
			}
			sawCause = true
		}
	}
	if !sawAMF || !sawRAN || !sawList || !sawCause {
		t.Errorf("missing IE: amf=%v ran=%v list=%v cause=%v (TS 38.413 §9.2.2.4)",
			sawAMF, sawRAN, sawList, sawCause)
	}
}

func TestEncodeUEContextReleaseRequest_RejectsBadInputs(t *testing.T) {
	if _, err := EncodeUEContextReleaseRequest(1, 2, 99, nil); err == nil {
		t.Errorf("expected error for out-of-range radio-network cause (TS 38.413 §9.3.1.2)")
	}
	if _, err := EncodeUEContextReleaseRequest(1, 2, CauseRadioConnectionWithUELost, []int64{256}); err == nil {
		t.Errorf("expected error for out-of-range PDU session ID (TS 38.413 §9.3.1.50)")
	}
}

// ─── §9.2.2.5 UE Context Release Command decode ───────────────────

// buildReleaseCommand synthesises the AMF-side wire bytes via the
// generated codec (same approach as the DL NAS decode test).
func buildReleaseCommand(t *testing.T, ids genngap.UENGAPIDs, cause *genngap.Cause) []byte {
	t.Helper()
	cmd := &genngap.UEContextReleaseCommand{
		ProtocolIEs: []genngap.UEContextReleaseCommandIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdUENGAPIDs),
				Criticality: genngap.CriticalityReject,
				Value: genngap.UEContextReleaseCommandIEsValue{
					Present:   genngap.UEContextReleaseCommandIEsValuePresentUENGAPIDs,
					UENGAPIDs: &ids,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdCause),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.UEContextReleaseCommandIEsValue{
					Present: genngap.UEContextReleaseCommandIEsValuePresentCause,
					Cause:   cause,
				},
			},
		},
	}
	inner, err := cmd.MarshalAPER()
	if err != nil {
		t.Fatalf("Release Command encode: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: ProcCodeUEContextRelease,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("envelope encode: %v", err)
	}
	return pdu
}

func nasCause(v genngap.CauseNas) *genngap.Cause {
	return &genngap.Cause{Present: genngap.CausePresentNas, Nas: &v}
}

func rnCause(v genngap.CauseRadioNetwork) *genngap.Cause {
	return &genngap.Cause{Present: genngap.CausePresentRadioNetwork, RadioNetwork: &v}
}

func TestDecodeUEContextReleaseCommand_IDPair(t *testing.T) {
	pdu := buildReleaseCommand(t, genngap.UENGAPIDs{
		Present: genngap.UENGAPIDsPresentUENGAPIDPair,
		UENGAPIDPair: &genngap.UENGAPIDPair{
			AMFUENGAPID: 0xDEADBEEF,
			RANUENGAPID: 42,
		},
	}, rnCause(genngap.CauseRadioNetworkReleaseDueTo5gcGeneratedReason))

	out, err := DecodeUEContextReleaseCommand(pdu)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.AMFUENGAPID != 0xDEADBEEF || !out.HasRANUEID || out.RANUENGAPID != 42 {
		t.Errorf("IDs = %+v, want pair (0xDEADBEEF, 42)", out)
	}
	if out.CauseRadioNetwork != int64(genngap.CauseRadioNetworkReleaseDueTo5gcGeneratedReason) {
		t.Errorf("cause = %d, want release-due-to-5gc-generated-reason", out.CauseRadioNetwork)
	}
}

func TestDecodeUEContextReleaseCommand_AMFIDOnly_NonRadioCause(t *testing.T) {
	amfID := genngap.AMFUENGAPID(7)
	pdu := buildReleaseCommand(t, genngap.UENGAPIDs{
		Present:     genngap.UENGAPIDsPresentAMFUENGAPID,
		AMFUENGAPID: &amfID,
	}, nasCause(genngap.CauseNasDeregister))

	out, err := DecodeUEContextReleaseCommand(pdu)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.AMFUENGAPID != 7 || out.HasRANUEID {
		t.Errorf("IDs = %+v, want AMF-only (7)", out)
	}
	if out.CauseRadioNetwork != -1 {
		t.Errorf("CauseRadioNetwork = %d, want -1 for a NAS cause", out.CauseRadioNetwork)
	}
}

func TestDecodeUEContextReleaseCommand_RejectsWrongProcCode(t *testing.T) {
	pdu, err := EncodeNGSetupRequest(testCfg())
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if _, err := DecodeUEContextReleaseCommand(pdu); err == nil {
		t.Errorf("expected error on wrong procedureCode")
	}
}

// ─── §9.2.2.6 UE Context Release Complete ─────────────────────────

func TestEncodeUEContextReleaseComplete_WireImageAndRoundTrip(t *testing.T) {
	pdu, err := EncodeUEContextReleaseComplete(0xDEADBEEF, 0x12345678)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	// 20=SuccessfulOutcome, 29=procedureCode 41 (id-UEContextRelease),
	// 00=criticality reject (TS 38.413 §9.4).
	const want = "20290015000002000a400560deadbeef00554005c012345678"
	if got := hex.EncodeToString(pdu); got != want {
		t.Errorf("wire image drifted (TS 38.413 §9.2.2.6)\n got=%s\nwant=%s", got, want)
	}

	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("envelope decode: %v", err)
	}
	if env.Type != wire.SuccessfulOutcome || env.ProcedureCode != ProcCodeUEContextRelease {
		t.Errorf("envelope type=%s pc=%d, want Successful/41", env.Type, env.ProcedureCode)
	}
	got := &genngap.UEContextReleaseComplete{}
	if err := got.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("UEContextReleaseComplete decode: %v", err)
	}
	var sawAMF, sawRAN bool
	for _, ie := range got.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID == nil || uint64(*ie.Value.AMFUENGAPID) != 0xDEADBEEF {
				t.Errorf("AMF-UE-NGAP-ID mismatch")
			}
			sawAMF = true
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID == nil || uint32(*ie.Value.RANUENGAPID) != 0x12345678 {
				t.Errorf("RAN-UE-NGAP-ID mismatch")
			}
			sawRAN = true
		}
	}
	if !sawAMF || !sawRAN {
		t.Errorf("missing mandatory IE (TS 38.413 §9.2.2.6)")
	}
}

// ─── Manager dispatch of the Release Command ──────────────────────

// captureConn is a minimal Conn that records Sends — enough to drive
// dispatchReleaseCommand without a live association.
type captureConn struct {
	mu    sync.Mutex
	sends [][]byte
}

func (c *captureConn) Send(data []byte, stream int) error {
	c.mu.Lock()
	c.sends = append(c.sends, append([]byte(nil), data...))
	c.mu.Unlock()
	return nil
}
func (c *captureConn) Recv() ([]byte, int, error) { return nil, 0, errors.New("not used") }
func (c *captureConn) RemoteAddr() string         { return "test" }
func (c *captureConn) Close() error               { return nil }

func newDispatchManager(conn Conn) *Manager {
	return &Manager{conn: conn, log: logger.Get("n3iwf.n2.manager.test")}
}

func TestManager_DispatchReleaseCommand_RoutesToCallback(t *testing.T) {
	conn := &captureConn{}
	m := newDispatchManager(conn)
	got := make(chan uint64, 1)
	m.RegisterUE(&UENGAPCtx{
		RANUEID:          42,
		OnReleaseCommand: func(amfUEID uint64) { got <- amfUEID },
	})
	m.dispatchReleaseCommand(&ReleaseCommand{
		AMFUENGAPID: 0xBEEF, RANUENGAPID: 42, HasRANUEID: true,
	})
	select {
	case id := <-got:
		if id != 0xBEEF {
			t.Errorf("callback amfUEID = %x, want BEEF", id)
		}
	default:
		t.Fatal("OnReleaseCommand did not fire")
	}
	if len(conn.sends) != 0 {
		t.Errorf("Manager sent %d PDUs — the Complete is the handler's job when a callback exists", len(conn.sends))
	}
}

func TestManager_DispatchReleaseCommand_UnknownUE_RepliesComplete(t *testing.T) {
	conn := &captureConn{}
	m := newDispatchManager(conn)
	// No registered UE: the context was already torn down locally —
	// §8.3.3.2 still gets its Release Complete, straight from the
	// Manager, so the AMF-side double release is a no-op.
	m.dispatchReleaseCommand(&ReleaseCommand{
		AMFUENGAPID: 0xBEEF, RANUENGAPID: 7, HasRANUEID: true,
	})
	if len(conn.sends) != 1 {
		t.Fatalf("sent %d PDUs, want 1 Release Complete (TS 38.413 §8.3.3.2)", len(conn.sends))
	}
	want, err := EncodeUEContextReleaseComplete(0xBEEF, 7)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(conn.sends[0], want) {
		t.Errorf("auto-Complete bytes mismatch\n got=%x\nwant=%x", conn.sends[0], want)
	}
}

func TestManager_DispatchReleaseCommand_AMFIDOnly_Dropped(t *testing.T) {
	conn := &captureConn{}
	m := newDispatchManager(conn)
	m.dispatchReleaseCommand(&ReleaseCommand{AMFUENGAPID: 0xBEEF, HasRANUEID: false})
	if len(conn.sends) != 0 {
		t.Errorf("AMF-ID-only Command answered — no RAN-side key to route or echo (TS 38.413 §9.2.2.5)")
	}
}
