// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smtx

import (
	"bytes"
	"strings"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// Concatenated-MT sequencing (TS 23.040 §9.2.3.24.1: N independent
// short messages, sent strictly one CP/RP transaction at a time) at
// the pure-handler level — the same contract the PersistentDispatcher
// executes against UDSF/etcd.

func segmentedEvent(pending [][]byte) fsm.Event {
	return fsm.Event{
		Type: EventCPDataSent,
		Data: map[string]any{
			FieldSUPI:      testSUPI,
			FieldTI:        byte(0x00),
			FieldRPRef:     byte(0x01),
			FieldDirection: DirectionMT,
			FieldCPData:    []byte{0xA1},
			FieldPending:   pending,
		},
	}
}

// TestHandle_SegmentQueueAdvance drives a 3-segment MT sequence: the
// send event queues the remainder; each RP-ACK pops the next segment
// (RPRef+1, TC1*/TR1N re-armed, Outcome.NextSegment for the caller to
// deliver), and the final RP-ACK tombstones the transaction.
func TestHandle_SegmentQueueAdvance(t *testing.T) {
	d := testDispatcher()
	pending := [][]byte{{0xA2}, {0xA3}}

	act := d.handle(initialTx(), segmentedEvent(pending))
	tx := act.Next.(*TxCtx)
	if len(tx.Pending) != 2 || tx.SegIndex != 1 || tx.SegTotal != 3 {
		t.Fatalf("after send: pending=%d segIndex=%d segTotal=%d, want 2/1/3",
			len(tx.Pending), tx.SegIndex, tx.SegTotal)
	}

	// CP-ACK → Wait for CP DATA; queue must survive.
	act = d.handle(tx, fsm.Event{Type: EventCPAck})
	tx = act.Next.(*TxCtx)
	if tx.CPState != CPWaitCPData || len(tx.Pending) != 2 {
		t.Fatalf("after CP-ACK: cp=%q pending=%d, want wait-cp-data/2", tx.CPState, len(tx.Pending))
	}

	// RP-ACK for segment 1 → segment 2 in flight.
	act = d.handle(tx, fsm.Event{Type: EventRPAck, Data: map[string]any{FieldRPRef: byte(0x01)}})
	tx, ok := act.Next.(*TxCtx)
	if !ok {
		t.Fatalf("segment-1 RP-ACK tombstoned the transaction; want advance")
	}
	if tx.CPState != CPWaitCPAck || tx.RPState != RPWaitRPAck {
		t.Fatalf("advanced states = cp=%q rp=%q, want wait-cp-ack/wait-rp-ack", tx.CPState, tx.RPState)
	}
	if tx.RPRef != 0x02 || !bytes.Equal(tx.CPData, []byte{0xA2}) || len(tx.Pending) != 1 {
		t.Fatalf("advanced tx = ref=0x%02X cpData=% X pending=%d, want 0x02 / A2 / 1",
			tx.RPRef, tx.CPData, len(tx.Pending))
	}
	if tx.SegIndex != 2 || tx.CPRetrans != 0 {
		t.Fatalf("advanced segIndex=%d retrans=%d, want 2/0", tx.SegIndex, tx.CPRetrans)
	}
	tc1 := findTimer(t, act.Timers, TimerTC1Star)
	if tc1.Cancel || tc1.After != timers.TC1Star {
		t.Fatalf("TC1* not re-armed for segment 2: %+v", tc1)
	}
	tr1 := findTimer(t, act.Timers, TimerTR1N)
	if tr1.Cancel || tr1.After != timers.TR1M {
		t.Fatalf("TR1N not re-armed for segment 2: %+v", tr1)
	}
	out := act.Reply.(*Outcome)
	if out.Kind != OutcomeComplete || !bytes.Equal(out.NextSegment, []byte{0xA2}) || !out.SendCPAck {
		t.Fatalf("segment-1 outcome = %+v, want Complete + NextSegment A2 + SendCPAck", out)
	}
	if out.SegIndex != 2 || out.SegTotal != 3 {
		t.Fatalf("outcome segment position = %d/%d, want 2/3", out.SegIndex, out.SegTotal)
	}

	// Segment 2: CP-ACK then RP-ACK (ref 0x02) → segment 3 in flight.
	tx = d.handle(tx, fsm.Event{Type: EventCPAck}).Next.(*TxCtx)
	act = d.handle(tx, fsm.Event{Type: EventRPAck, Data: map[string]any{FieldRPRef: byte(0x02)}})
	tx = act.Next.(*TxCtx)
	if tx.RPRef != 0x03 || !bytes.Equal(tx.CPData, []byte{0xA3}) || len(tx.Pending) != 0 {
		t.Fatalf("segment 3 tx = ref=0x%02X cpData=% X pending=%d, want 0x03 / A3 / 0",
			tx.RPRef, tx.CPData, len(tx.Pending))
	}

	// Final RP-ACK → tombstone, no NextSegment.
	tx = d.handle(tx, fsm.Event{Type: EventCPAck}).Next.(*TxCtx)
	act = d.handle(tx, fsm.Event{Type: EventRPAck, Data: map[string]any{FieldRPRef: byte(0x03)}})
	if act.Next != fsm.Tombstone {
		t.Fatalf("final RP-ACK: Next = %v, want Tombstone", act.Next)
	}
	out = act.Reply.(*Outcome)
	if out.Kind != OutcomeComplete || len(out.NextSegment) != 0 {
		t.Fatalf("final outcome = %+v, want Complete without NextSegment", out)
	}
}

// TestHandle_SegmentAbortDropsRemainder — any abnormal end mid-
// sequence (RP-ERROR / TR1N expiry / TC1* exhaustion / CP-ERROR)
// tombstones the transaction WITH its queued segments and reports the
// abandoned count.
func TestHandle_SegmentAbortDropsRemainder(t *testing.T) {
	d := testDispatcher()
	mk := func() *TxCtx {
		return &TxCtx{
			CPState: CPWaitCPData, RPState: RPWaitRPAck,
			SUPI: testSUPI, RPRef: 0x01, Direction: DirectionMT,
			Pending: [][]byte{{0xA2}, {0xA3}}, SegIndex: 1, SegTotal: 3,
		}
	}

	// RP-ERROR.
	act := d.handle(mk(), fsm.Event{Type: EventRPError,
		Data: map[string]any{FieldRPRef: byte(0x01), FieldCause: byte(41)}})
	if act.Next != fsm.Tombstone {
		t.Fatalf("RP-ERROR: Next = %v, want Tombstone", act.Next)
	}
	out := act.Reply.(*Outcome)
	if len(out.NextSegment) != 0 || !strings.Contains(out.Reason, "2 queued concatenated segment(s) abandoned") {
		t.Fatalf("RP-ERROR outcome = %+v, want abandoned remainder in Reason", out)
	}

	// TR1N expiry.
	act = d.handle(mk(), fsm.Event{Type: EventTR1NExpired})
	if act.Next != fsm.Tombstone {
		t.Fatalf("TR1N: Next = %v, want Tombstone", act.Next)
	}
	if out = act.Reply.(*Outcome); !strings.Contains(out.Reason, "abandoned") {
		t.Fatalf("TR1N outcome reason = %q, want abandoned note", out.Reason)
	}

	// TC1* exhaustion.
	ex := mk()
	ex.CPState = CPWaitCPAck
	ex.CPRetrans = timers.SMSCPMaxRetransmit
	act = d.handle(ex, fsm.Event{Type: EventTC1StarExpired})
	if act.Next != fsm.Tombstone {
		t.Fatalf("TC1* exhaustion: Next = %v, want Tombstone", act.Next)
	}
	if out = act.Reply.(*Outcome); !strings.Contains(out.Reason, "abandoned") {
		t.Fatalf("TC1* outcome reason = %q, want abandoned note", out.Reason)
	}

	// CP-ERROR.
	act = d.handle(mk(), fsm.Event{Type: EventCPError, Data: map[string]any{FieldCause: byte(17)}})
	if act.Next != fsm.Tombstone {
		t.Fatalf("CP-ERROR: Next = %v, want Tombstone", act.Next)
	}
	if out = act.Reply.(*Outcome); !strings.Contains(out.Reason, "abandoned") {
		t.Fatalf("CP-ERROR outcome reason = %q, want abandoned note", out.Reason)
	}
}

// TestCodec_RoundTrip_Pending — the segment queue survives the UDSF
// JSON round trip, so a replica inheriting the record after a pod
// death resumes the sequence with the queue intact.
func TestCodec_RoundTrip_Pending(t *testing.T) {
	in := &TxCtx{
		CPState: CPWaitCPAck, RPState: RPWaitRPAck,
		SUPI: testSUPI, TI: 0x00, RPRef: 0x02, Direction: DirectionMT,
		CPData:   []byte{0xA2},
		Pending:  [][]byte{{0xA3}, {0xA4}},
		SegIndex: 2, SegTotal: 4,
	}
	raw, err := (Codec{}).Marshal(in)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	back, err := (Codec{}).Unmarshal(raw)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	out := back.(*TxCtx)
	if len(out.Pending) != 2 || !bytes.Equal(out.Pending[0], []byte{0xA3}) || !bytes.Equal(out.Pending[1], []byte{0xA4}) {
		t.Fatalf("Pending after round trip = %v", out.Pending)
	}
	if out.SegIndex != 2 || out.SegTotal != 4 || out.RPRef != 0x02 {
		t.Fatalf("round trip lost sequence position: %+v", out)
	}

	// The reloaded state advances exactly like the original: RP-ACK
	// (after CP-ACK) pops 0xA3.
	d := testDispatcher()
	out2 := d.handle(out, fsm.Event{Type: EventCPAck}).Next.(*TxCtx)
	act := d.handle(out2, fsm.Event{Type: EventRPAck, Data: map[string]any{FieldRPRef: byte(0x02)}})
	adv := act.Next.(*TxCtx)
	if !bytes.Equal(adv.CPData, []byte{0xA3}) || adv.RPRef != 0x03 || adv.SegIndex != 3 {
		t.Fatalf("resumed advance = cpData % X ref 0x%02X seg %d, want A3/0x03/3",
			adv.CPData, adv.RPRef, adv.SegIndex)
	}
}
