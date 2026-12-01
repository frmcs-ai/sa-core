// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package smtx supervises the network-side SM transactions of the
// SMSF per TS 24.011: the SMC-5G entity (CP layer, states in
// TS 24.011 §5.2.4, procedures §5.3.2.2) and the SMR entity (RP
// layer, states §6.2.2, procedures §6.3.1).
//
// Every per-transaction fact — CP/RP state, retransmit counter, the
// pending CP-DATA bytes, TI, RP reference — lives in a UDSF record
// managed by fsm.PersistentDispatcher, and every timer is an
// etcd-scheduler entry (platform/scheduler), so a pod restart loses
// neither the supervision state nor the pending expiries: any SMSF
// replica whose scheduler wins the leader lock picks up the fire.
//
// Timer naming: TS 24.011 §6.2.2.2 / §6.2.2.3 call the network-side
// SMR timers TR1N / TR2N (the MS-side twins are TR1M / TR2M). The
// value requirement in TS 24.011 §10.1 is stated once against the
// M-named timers; infra/timers exports only those constants, so this
// package uses timers.TR1M as the TR1N operational value.
package smtx

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// Direction discriminates which network-side CP-DATA send the
// transaction supervises.
const (
	// DirectionMT — MT short-message delivery: the SMSF sent
	// CP-DATA(RP-DATA) toward the UE (TS 24.011 §5.3.2.2 N1 mode,
	// SMC-5G on the SMSF) and, at the RP layer, the SMR entered
	// Wait for RP-ACK (TS 24.011 §6.2.2.2).
	DirectionMT = "mt"
	// DirectionMOAck — the SMSF acknowledged an MO short message:
	// it sent CP-DATA(RP-ACK) toward the UE and waits only for the
	// CP-ACK (TS 24.011 §5.3.2.2 — "On receipt of the CP-ACK message
	// in response to the CP-DATA (RP ACK) message in the Wait for
	// CP-ACK state, the SMC-5G resets the timer TC1* and enters the
	// Idle State").
	DirectionMOAck = "mo-ack"
)

// CP-layer (SMC-5G) states — TS 24.011 §5.2.4. Idle is the initial
// and terminal state; terminal transactions are tombstoned rather
// than stored as Idle.
const (
	CPIdle = "idle"
	// CPWaitCPAck — MT-Wait for CP-ACK (TS 24.011 §5.2.4.2.2 for the
	// MT case; §5.2.4.1.3 for the MO case): the SMSF has initiated
	// the transfer of a CP-DATA message and TC1* is running.
	CPWaitCPAck = "wait-cp-ack"
	// CPWaitCPData — MT-Wait for CP DATA (TS 24.011 §5.2.4.2.3): the
	// CP-ACK for CP-DATA(RP-DATA) arrived; the SMSF now waits for
	// the UE's CP-DATA carrying the RP-ACK/RP-ERROR.
	CPWaitCPData = "wait-cp-data"
)

// RP-layer (SMR) states — TS 24.011 §6.2.2.
const (
	RPIdle = "idle"
	// RPWaitRPAck — Wait for RP-ACK (TS 24.011 §6.2.2.2): the SMR
	// has passed the RP-DATA message to the SMC entity and set the
	// timer TR1N.
	RPWaitRPAck = "wait-rp-ack"
)

// Timer IDs — stable strings so a peer SMSF replica reading the UDSF
// record can correlate the (entity, timerID) tuple with the etcd
// scheduler entries it inherited.
const (
	// TimerTC1Star — CP-DATA → CP-ACK guard (TS 24.011 §5.3.2.2).
	TimerTC1Star = "TC1STAR"
	// TimerTR1N — MT RP-DATA → RP-ACK guard, network side
	// (TS 24.011 §6.2.2.2).
	TimerTR1N = "TR1N"
)

// Event types for the SM-transaction FSM. Numeric values are
// package-internal — they never appear on the wire (but they DO get
// persisted inside etcd scheduler records via TimerOp.OnFire, so
// renumbering invalidates in-flight timers).
const (
	// EventCPDataSent — the SMSF handed a CP-DATA to the AMF
	// (N1N2MessageTransfer). Arms TC1* and, for DirectionMT, TR1N.
	EventCPDataSent = iota + 1
	// EventCPAck — the UE's CP-ACK arrived (TS 24.011 §5.3.2.2).
	EventCPAck
	// EventRPAck — the UE's RP-ACK arrived (TS 24.011 §6.3.1 case a).
	EventRPAck
	// EventRPError — the UE's RP-ERROR arrived (TS 24.011 §6.3.1
	// case a — handled like RP-ACK, but the report carries the cause).
	EventRPError
	// EventCPError — the UE's CP-ERROR arrived (TS 24.011 §5.3.4:
	// error indication to SM-RL, TC1* reset, Idle).
	EventCPError
	// EventTC1StarExpired — fired by the persistent scheduler.
	EventTC1StarExpired
	// EventTR1NExpired — fired by the persistent scheduler.
	EventTR1NExpired
	// EventAbort — internal cleanup when the initial CP-DATA never
	// reached the AMF (lower-layer abort, TS 24.011 §5.3.4).
	EventAbort
)

// Event data keys.
const (
	FieldSUPI      = "supi"
	FieldTI        = "ti"
	FieldRPRef     = "rpRef"
	FieldDirection = "direction"
	FieldCPData    = "cpData"
	FieldCause     = "cause"
	// FieldPending — remaining concatenated MT segments ([][]byte of
	// fully-encoded CP-DATA PDUs), queued behind FieldCPData.
	FieldPending = "pending"
)

// TxCtx is the UDSF-persisted SM-transaction record: one network-side
// SMC-5G + SMR entity pair (TS 24.011 §5.2.4 / §6.2.2), keyed by
// direction + SUPI.
type TxCtx struct {
	// CPState — network-side SMC-5G state (TS 24.011 §5.2.4).
	CPState string `json:"cpState"`
	// RPState — network-side SMR state (TS 24.011 §6.2.2).
	RPState string `json:"rpState"`
	// SUPI of the UE the transaction addresses.
	SUPI string `json:"supi"`
	// TI is the CP transaction identifier (TS 24.011 §8.1.2).
	TI byte `json:"ti"`
	// RPRef is the RP-Message Reference (TS 24.011 §8.2.3) the RP-ACK
	// must echo (TS 24.011 §6.3.1 case a — "containing the same
	// reference number as the transmitted RP-DATA message").
	RPRef byte `json:"rpRef"`
	// Direction — DirectionMT or DirectionMOAck.
	Direction string `json:"direction"`
	// CPData is the pending CP-DATA PDU, retained verbatim for TC1*
	// retransmission (TS 24.011 §5.3.2.2).
	CPData []byte `json:"cpData,omitempty"`
	// Pending are the not-yet-sent CP-DATA PDUs of the remaining
	// concatenated MT segments (TS 23.040 §9.2.3.24.1 — each segment
	// is an independent short message, so each gets its own CP/RP
	// transaction). Persisted with the record so a pod death resumes
	// the sequence: when the in-flight segment's RP-ACK arrives, the
	// next entry is popped, RPRef incremented, and TC1*/TR1N re-armed.
	Pending [][]byte `json:"pending,omitempty"`
	// SegIndex / SegTotal locate the in-flight segment (1-based) —
	// bookkeeping for logs and reports; zero for single-part.
	SegIndex int `json:"segIndex,omitempty"`
	SegTotal int `json:"segTotal,omitempty"`
	// CPRetrans counts CP-DATA retransmissions performed so far;
	// bounded by timers.SMSCPMaxRetransmit (TS 24.011 §5.3.2.1 —
	// "shall be either 1, 2 or 3").
	CPRetrans int `json:"cpRetrans"`
	// LastEventAt is bookkeeping for debugging.
	LastEventAt time.Time `json:"lastEventAt"`
}

// String implements fsm.State.
func (t *TxCtx) String() string {
	return fmt.Sprintf("smtx[%s cp=%s rp=%s retrans=%d]", t.Direction, t.CPState, t.RPState, t.CPRetrans)
}

// idle reports whether the transaction never left the initial state —
// the stale-fire / unknown-transaction guard.
func (t *TxCtx) idle() bool { return t.CPState == CPIdle && t.RPState == RPIdle }

// Codec is the JSON StateCodec for TxCtx.
type Codec struct{}

// Marshal implements fsm.StateCodec.
func (Codec) Marshal(s fsm.State) ([]byte, error) {
	t, ok := s.(*TxCtx)
	if !ok {
		return nil, fmt.Errorf("smtx: Marshal: unexpected state type %T", s)
	}
	return json.Marshal(t)
}

// Unmarshal implements fsm.StateCodec.
func (Codec) Unmarshal(b []byte) (fsm.State, error) {
	var t TxCtx
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("smtx: Unmarshal: %w", err)
	}
	return &t, nil
}

// KeyFor is the UDSF/etcd entity key for a transaction. One
// outstanding transaction per (direction, SUPI) — the SMSF allocates
// a single TI per direction (TS 24.011 §5.3 identifies SMC instances
// by TI; parallel transactions per UE are a later slice).
func KeyFor(direction, supi string) string { return direction + ":" + supi }
