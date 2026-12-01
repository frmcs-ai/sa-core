// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// sendConn records what was written, so a test can tell "sent a reject"
// from "silently dropped".
type sendConn struct {
	fakeConn
	sent [][]byte
}

func (s *sendConn) Send(b []byte, _ int) error {
	s.sent = append(s.sent, append([]byte(nil), b...))
	return nil
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestAdmitNilAdmitsEverything(t *testing.T) {
	c := &sendConn{}
	if !admit(nil, c, 7, 0, discard()) {
		t.Fatal("a nil Admission must admit")
	}
	if len(c.sent) != 0 {
		t.Fatalf("nil Admission sent %d PDUs", len(c.sent))
	}
}

// A half-configured Admission — a decision with no encoder — must
// admit rather than shed silently. Shedding without being able to tell
// the UE why produces a UE that retries immediately, which is the
// behaviour congestion control exists to prevent.
func TestAdmitPartiallyConfiguredAdmits(t *testing.T) {
	c := &sendConn{}
	adm := &Admission{Decide: func() (time.Duration, bool) { return time.Minute, true }}
	if !admit(adm, c, 7, 0, discard()) {
		t.Fatal("an Admission with no Encode must admit")
	}
	if len(c.sent) != 0 {
		t.Fatalf("sent %d PDUs with no encoder", len(c.sent))
	}
}

func TestAdmitPassesThroughWhenNotShedding(t *testing.T) {
	c := &sendConn{}
	adm := &Admission{
		Decide: func() (time.Duration, bool) { return 0, false },
		Encode: func(time.Duration) ([]byte, error) { t.Fatal("encoded a reject for an admitted UE"); return nil, nil },
	}
	if !admit(adm, c, 7, 0, discard()) {
		t.Fatal("Decide said admit; admit said otherwise")
	}
	if len(c.sent) != 0 {
		t.Fatalf("sent %d PDUs for an admitted UE", len(c.sent))
	}
}

// The shed path must actually reach the UE with the back-off the
// controller chose — and must reach it as a DownlinkNASTransport, not
// as a bare NAS blob.
func TestAdmitShedsWithTheChosenBackoff(t *testing.T) {
	c := &sendConn{}
	var gotBackoff time.Duration
	adm := &Admission{
		Decide: func() (time.Duration, bool) { return 90 * time.Second, true },
		Encode: func(d time.Duration) ([]byte, error) {
			gotBackoff = d
			return []byte{0x7e, 0x00, 0x44, 0x16}, nil
		},
	}
	if admit(adm, c, 7, 0, discard()) {
		t.Fatal("Decide said shed; admit admitted")
	}
	if gotBackoff != 90*time.Second {
		t.Fatalf("encoder got %v, want the controller's 90s", gotBackoff)
	}
	if len(c.sent) != 1 {
		t.Fatalf("sent %d PDUs, want exactly one reject", len(c.sent))
	}
	// procedureCode 4 = DownlinkNASTransport. Checking the wrapper
	// rather than the payload: the payload is the encoder's business,
	// the wrapper is this function's.
	env, err := wire.Decode(c.sent[0])
	if err != nil {
		t.Fatalf("shed PDU does not decode as NGAP: %v", err)
	}
	if env.ProcedureCode != procCodeDownlinkNASTransport {
		t.Fatalf("shed PDU procedureCode = %d, want %d",
			env.ProcedureCode, procCodeDownlinkNASTransport)
	}
}

// An encoder failure must drop, not send a malformed PDU: the UE's own
// T3510 then expires and it retries, which is the same outcome a
// reject produces, only later.
func TestAdmitDropsOnEncodeFailure(t *testing.T) {
	c := &sendConn{}
	adm := &Admission{
		Decide: func() (time.Duration, bool) { return time.Minute, true },
		Encode: func(time.Duration) ([]byte, error) { return nil, errEncodeForTest },
	}
	if admit(adm, c, 7, 0, discard()) {
		t.Fatal("admitted after an encode failure")
	}
	if len(c.sent) != 0 {
		t.Fatalf("sent %d PDUs after an encode failure", len(c.sent))
	}
}

var errEncodeForTest = errTest("encode failed")

type errTest string

func (e errTest) Error() string { return string(e) }
