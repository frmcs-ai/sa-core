// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smtx

import (
	"log/slog"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// The handler is a pure (state × event) → Action function; these
// tests drive it directly — Action.Timers / Action.Next / Action.Reply
// ARE the contract the PersistentDispatcher + etcd scheduler execute.

const testSUPI = "imsi-001010000000001"

func testDispatcher() *Dispatcher {
	return &Dispatcher{cfg: Config{Logger: slog.Default()}}
}

func initialTx() *TxCtx { return &TxCtx{CPState: CPIdle, RPState: RPIdle} }

func cpDataSentEvent(direction string) fsm.Event {
	return fsm.Event{
		Type: EventCPDataSent,
		Data: map[string]any{
			FieldSUPI:      testSUPI,
			FieldTI:        byte(0x00),
			FieldRPRef:     byte(0x01),
			FieldDirection: direction,
			FieldCPData:    []byte{0x09, 0x01, 0x02, 0xAA, 0xBB},
		},
	}
}

func findTimer(t *testing.T, ops []fsm.TimerOp, id string) fsm.TimerOp {
	t.Helper()
	for _, op := range ops {
		if op.ID == id {
			return op
		}
	}
	t.Fatalf("no TimerOp %q in %+v", id, ops)
	return fsm.TimerOp{}
}

// TestHandle_ArmOnCPDataSend — TS 24.011 §5.3.2.2: sending
// CP-DATA(RP-DATA) sets TC1* and enters Wait for CP-ACK; the SMR sets
// TR1N and enters Wait for RP-ACK (TS 24.011 §6.2.2.2). Values must
// come from infra/timers.
func TestHandle_ArmOnCPDataSend(t *testing.T) {
	d := testDispatcher()
	act := d.handle(initialTx(), cpDataSentEvent(DirectionMT))

	next, ok := act.Next.(*TxCtx)
	if !ok {
		t.Fatalf("Next = %T, want *TxCtx", act.Next)
	}
	if next.CPState != CPWaitCPAck {
		t.Errorf("CPState = %q, want %q", next.CPState, CPWaitCPAck)
	}
	if next.RPState != RPWaitRPAck {
		t.Errorf("RPState = %q, want %q", next.RPState, RPWaitRPAck)
	}
	if len(next.CPData) == 0 {
		t.Error("pending CP-DATA not retained for retransmission")
	}
	if next.CPRetrans != 0 {
		t.Errorf("CPRetrans = %d, want 0", next.CPRetrans)
	}

	tc1 := findTimer(t, act.Timers, TimerTC1Star)
	if tc1.Cancel || tc1.After != timers.TC1Star {
		t.Errorf("TC1* op = %+v, want arm After=%v", tc1, timers.TC1Star)
	}
	if tc1.OnFire.Type != EventTC1StarExpired {
		t.Errorf("TC1* OnFire.Type = %d, want EventTC1StarExpired", tc1.OnFire.Type)
	}
	tr1 := findTimer(t, act.Timers, TimerTR1N)
	if tr1.Cancel || tr1.After != timers.TR1M {
		t.Errorf("TR1N op = %+v, want arm After=%v (timers.TR1M)", tr1, timers.TR1M)
	}
	if tr1.OnFire.Type != EventTR1NExpired {
		t.Errorf("TR1N OnFire.Type = %d, want EventTR1NExpired", tr1.OnFire.Type)
	}
}

// TestHandle_ArmOnCPDataSend_MOAck — the MO RP-ACK send guards only
// the CP layer: TC1* armed, no TR1N (the MO RP transaction ended when
// the RP-ACK was generated, TS 24.011 §6.3.1).
func TestHandle_ArmOnCPDataSend_MOAck(t *testing.T) {
	d := testDispatcher()
	act := d.handle(initialTx(), cpDataSentEvent(DirectionMOAck))

	next := act.Next.(*TxCtx)
	if next.CPState != CPWaitCPAck || next.RPState != RPIdle {
		t.Errorf("states = cp=%q rp=%q, want wait-cp-ack/idle", next.CPState, next.RPState)
	}
	findTimer(t, act.Timers, TimerTC1Star)
	for _, op := range act.Timers {
		if op.ID == TimerTR1N {
			t.Errorf("MO-ack transaction must not arm TR1N: %+v", op)
		}
	}
}

// TestHandle_CancelOnCPAck — TS 24.011 §5.3.2.2: CP-ACK in Wait for
// CP-ACK resets TC1*; for CP-DATA(RP-DATA) the SMC-5G enters Wait for
// CP DATA (TR1N keeps running), for CP-DATA(RP-ACK) it enters Idle.
func TestHandle_CancelOnCPAck(t *testing.T) {
	d := testDispatcher()

	mt := &TxCtx{
		CPState: CPWaitCPAck, RPState: RPWaitRPAck,
		SUPI: testSUPI, RPRef: 0x01, Direction: DirectionMT,
		CPData: []byte{0x01},
	}
	act := d.handle(mt, fsm.Event{Type: EventCPAck})
	next, ok := act.Next.(*TxCtx)
	if !ok {
		t.Fatalf("Next = %T, want *TxCtx", act.Next)
	}
	if next.CPState != CPWaitCPData {
		t.Errorf("CPState = %q, want %q", next.CPState, CPWaitCPData)
	}
	if next.RPState != RPWaitRPAck {
		t.Errorf("RPState = %q, want %q (TR1N still supervising)", next.RPState, RPWaitRPAck)
	}
	tc1 := findTimer(t, act.Timers, TimerTC1Star)
	if !tc1.Cancel {
		t.Errorf("TC1* op = %+v, want Cancel", tc1)
	}
	for _, op := range act.Timers {
		if op.ID == TimerTR1N {
			t.Errorf("CP-ACK must not touch TR1N: %+v", op)
		}
	}

	// MO-ack direction: CP-ACK answering CP-DATA(RP-ACK) → Idle.
	mo := &TxCtx{
		CPState: CPWaitCPAck, RPState: RPIdle,
		SUPI: testSUPI, Direction: DirectionMOAck, CPData: []byte{0x01},
	}
	act = d.handle(mo, fsm.Event{Type: EventCPAck})
	if act.Next != fsm.Tombstone {
		t.Errorf("MO-ack CP-ACK: Next = %v, want Tombstone (Idle)", act.Next)
	}
}

// TestHandle_TC1StarRetransmitExhaustion — TS 24.011 §5.3.2.2: each
// TC1* expiry in Wait for CP-ACK retransmits the CP-DATA and re-arms;
// after timers.SMSCPMaxRetransmit retransmissions the next expiry
// aborts with an error report and enters Idle (with TR1N reset per
// TS 24.011 §6.3.1 case b).
func TestHandle_TC1StarRetransmitExhaustion(t *testing.T) {
	d := testDispatcher()
	pdu := []byte{0x09, 0x01, 0x02, 0xAA, 0xBB}
	tx := &TxCtx{
		CPState: CPWaitCPAck, RPState: RPWaitRPAck,
		SUPI: testSUPI, RPRef: 0x01, Direction: DirectionMT, CPData: pdu,
	}

	for i := 0; i < timers.SMSCPMaxRetransmit; i++ {
		act := d.handle(tx, fsm.Event{Type: EventTC1StarExpired})
		next, ok := act.Next.(*TxCtx)
		if !ok {
			t.Fatalf("fire %d: Next = %T, want *TxCtx", i+1, act.Next)
		}
		if next.CPRetrans != i+1 {
			t.Fatalf("fire %d: CPRetrans = %d, want %d", i+1, next.CPRetrans, i+1)
		}
		rearm := findTimer(t, act.Timers, TimerTC1Star)
		if rearm.Cancel || rearm.After != timers.TC1Star {
			t.Fatalf("fire %d: TC1* op = %+v, want re-arm", i+1, rearm)
		}
		out, ok := act.Reply.(*Outcome)
		if !ok || out.Kind != OutcomeRetransmit {
			t.Fatalf("fire %d: Reply = %+v, want OutcomeRetransmit", i+1, act.Reply)
		}
		if string(out.CPData) != string(pdu) {
			t.Fatalf("fire %d: retransmit payload mismatch", i+1)
		}
		tx = next
	}

	// Retransmissions exhausted — the next expiry aborts.
	act := d.handle(tx, fsm.Event{Type: EventTC1StarExpired})
	if act.Next != fsm.Tombstone {
		t.Errorf("exhausted fire: Next = %v, want Tombstone (Idle)", act.Next)
	}
	out, ok := act.Reply.(*Outcome)
	if !ok || out.Kind != OutcomeAbort {
		t.Fatalf("exhausted fire: Reply = %+v, want OutcomeAbort (error report)", act.Reply)
	}
	tr1 := findTimer(t, act.Timers, TimerTR1N)
	if !tr1.Cancel {
		t.Errorf("exhausted fire: TR1N op = %+v, want Cancel", tr1)
	}
}

// TestHandle_TR1NExpiryAborts — TS 24.011 §6.3.1 case c: TR1N expiry
// in Wait for RP-ACK aborts the transaction with a report indication;
// TC1* is reset.
func TestHandle_TR1NExpiryAborts(t *testing.T) {
	d := testDispatcher()
	tx := &TxCtx{
		CPState: CPWaitCPData, RPState: RPWaitRPAck,
		SUPI: testSUPI, RPRef: 0x01, Direction: DirectionMT,
	}
	act := d.handle(tx, fsm.Event{Type: EventTR1NExpired})
	if act.Next != fsm.Tombstone {
		t.Errorf("Next = %v, want Tombstone (Idle)", act.Next)
	}
	out, ok := act.Reply.(*Outcome)
	if !ok || out.Kind != OutcomeAbort {
		t.Fatalf("Reply = %+v, want OutcomeAbort", act.Reply)
	}
	tc1 := findTimer(t, act.Timers, TimerTC1Star)
	if !tc1.Cancel {
		t.Errorf("TC1* op = %+v, want Cancel", tc1)
	}
}

// TestHandle_RPAckCompletes — TS 24.011 §6.3.1 case a: an RP-ACK with
// the matching reference resets TR1N and the SMR enters Idle; the
// caller is told to CP-ACK the UE's CP-DATA. A mismatched reference
// is ignored.
func TestHandle_RPAckCompletes(t *testing.T) {
	d := testDispatcher()
	tx := &TxCtx{
		CPState: CPWaitCPData, RPState: RPWaitRPAck,
		SUPI: testSUPI, TI: 0x00, RPRef: 0x01, Direction: DirectionMT,
	}

	// Mismatched reference → stale, no state change.
	act := d.handle(tx, fsm.Event{
		Type: EventRPAck,
		Data: map[string]any{FieldRPRef: byte(0x7F)},
	})
	if act.Next != nil {
		t.Errorf("ref mismatch: Next = %v, want nil (ignored)", act.Next)
	}

	// Matching reference → complete.
	act = d.handle(tx, fsm.Event{
		Type: EventRPAck,
		Data: map[string]any{FieldRPRef: byte(0x01)},
	})
	if act.Next != fsm.Tombstone {
		t.Errorf("Next = %v, want Tombstone (Idle)", act.Next)
	}
	out, ok := act.Reply.(*Outcome)
	if !ok || out.Kind != OutcomeComplete || !out.SendCPAck {
		t.Fatalf("Reply = %+v, want OutcomeComplete with SendCPAck", act.Reply)
	}
	if out.Reason != "" {
		t.Errorf("RP-ACK Reason = %q, want empty", out.Reason)
	}
	tr1 := findTimer(t, act.Timers, TimerTR1N)
	if !tr1.Cancel {
		t.Errorf("TR1N op = %+v, want Cancel", tr1)
	}

	// RP-ERROR carries the cause into the report.
	act = d.handle(tx, fsm.Event{
		Type: EventRPError,
		Data: map[string]any{FieldRPRef: byte(0x01), FieldCause: byte(41)},
	})
	out, ok = act.Reply.(*Outcome)
	if !ok || out.Kind != OutcomeComplete || out.Reason == "" {
		t.Fatalf("RP-ERROR Reply = %+v, want OutcomeComplete with Reason", act.Reply)
	}
}

// TestHandle_StaleFireTolerated — expiries and ACKs for a state the
// transaction already left (including a tombstoned record, which the
// PersistentDispatcher reloads as Initial) must be no-ops: no state
// write, no timers, no side effects.
func TestHandle_StaleFireTolerated(t *testing.T) {
	d := testDispatcher()

	for _, evType := range []int{EventTC1StarExpired, EventTR1NExpired, EventCPAck, EventCPError, EventAbort} {
		act := d.handle(initialTx(), fsm.Event{Type: evType})
		if act.Next != nil || len(act.Timers) != 0 {
			t.Errorf("event %d on Initial: Action = %+v, want empty", evType, act)
		}
		if out, ok := act.Reply.(*Outcome); ok && out.Kind != OutcomeNone {
			t.Errorf("event %d on Initial: Reply = %+v, want none", evType, out)
		}
	}

	// TC1* fire after the CP-ACK already moved the SMC on.
	tx := &TxCtx{
		CPState: CPWaitCPData, RPState: RPWaitRPAck,
		SUPI: testSUPI, RPRef: 0x01, Direction: DirectionMT,
	}
	act := d.handle(tx, fsm.Event{Type: EventTC1StarExpired})
	if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
		t.Errorf("stale TC1* fire: Action = %+v, want empty", act)
	}

	// TR1N fire when the SMR is not waiting (MO-ack transaction).
	mo := &TxCtx{
		CPState: CPWaitCPAck, RPState: RPIdle,
		SUPI: testSUPI, Direction: DirectionMOAck,
	}
	act = d.handle(mo, fsm.Event{Type: EventTR1NExpired})
	if act.Next != nil || len(act.Timers) != 0 || act.Reply != nil {
		t.Errorf("stale TR1N fire: Action = %+v, want empty", act)
	}
}

// TestHandle_CPErrorAborts — TS 24.011 §5.3.4: CP-ERROR → error
// indication to SM-RL, both timers reset, Idle.
func TestHandle_CPErrorAborts(t *testing.T) {
	d := testDispatcher()
	tx := &TxCtx{
		CPState: CPWaitCPAck, RPState: RPWaitRPAck,
		SUPI: testSUPI, RPRef: 0x01, Direction: DirectionMT, CPData: []byte{0x01},
	}
	act := d.handle(tx, fsm.Event{Type: EventCPError, Data: map[string]any{FieldCause: byte(81)}})
	if act.Next != fsm.Tombstone {
		t.Errorf("Next = %v, want Tombstone", act.Next)
	}
	out, ok := act.Reply.(*Outcome)
	if !ok || out.Kind != OutcomeAbort {
		t.Fatalf("Reply = %+v, want OutcomeAbort", act.Reply)
	}
	if !findTimer(t, act.Timers, TimerTC1Star).Cancel || !findTimer(t, act.Timers, TimerTR1N).Cancel {
		t.Error("CP-ERROR must cancel both TC1* and TR1N")
	}
}

// TestCodec_RoundTrip — the UDSF record must round-trip every
// supervision field (a replica that inherits the record depends on
// it).
func TestCodec_RoundTrip(t *testing.T) {
	in := &TxCtx{
		CPState: CPWaitCPAck, RPState: RPWaitRPAck,
		SUPI: testSUPI, TI: 0x02, RPRef: 0x7F, Direction: DirectionMT,
		CPData: []byte{0x09, 0x01, 0x02, 0xAA, 0xBB}, CPRetrans: 2,
	}
	raw, err := Codec{}.Marshal(in)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := Codec{}.Unmarshal(raw)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	out := got.(*TxCtx)
	if out.CPState != in.CPState || out.RPState != in.RPState ||
		out.SUPI != in.SUPI || out.TI != in.TI || out.RPRef != in.RPRef ||
		out.Direction != in.Direction || out.CPRetrans != in.CPRetrans ||
		string(out.CPData) != string(in.CPData) {
		t.Errorf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
	}
}
