// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smtx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF realm/storage for SM-transaction records. Realm matches the
// SMSF's UE-context realm so one UDSF tenancy covers the NF.
const (
	realm   = "smsf"
	storage = "sm-transactions"
)

// DeliverFunc pushes a downlink NAS-SMS payload to the UE via the
// serving AMF — same shape as server.AMFDeliverer.DeliverSMS. Used
// for TC1* retransmission of the pending CP-DATA.
type DeliverFunc func(ctx context.Context, supi string, n1 []byte) error

// OutcomeKind discriminates what the caller must do with an Outcome.
type OutcomeKind int

const (
	// OutcomeNone — nothing to do (stale event, duplicate, unknown
	// transaction).
	OutcomeNone OutcomeKind = iota
	// OutcomeRetransmit — resend Outcome.CPData to Outcome.SUPI
	// (TS 24.011 §5.3.2.2 — "If the timer TC1* expires in the Wait
	// for CP-ACK state, the CP-DATA message is retransmitted").
	OutcomeRetransmit
	// OutcomeAbort — the transaction ended abnormally; an error
	// report is due to SM-RL / SM-TL (TS 24.011 §5.3.2.2 / §6.3.1).
	OutcomeAbort
	// OutcomeComplete — the transaction ended normally (RP-ACK) or
	// with a peer-reported failure (RP-ERROR, Reason non-empty).
	// SendCPAck tells the caller to CP-ACK the UE's CP-DATA.
	OutcomeComplete
)

// Outcome is the Handler's Action.Reply — the side effect the
// dispatcher (or SBI handler) performs OUTSIDE the per-entity lock.
type Outcome struct {
	Kind      OutcomeKind
	SUPI      string
	TI        byte
	CPData    []byte
	SendCPAck bool
	Reason    string
	// NextSegment is set on an OutcomeComplete that advanced a
	// concatenated MT sequence (TS 23.040 §9.2.3.24.1): the caller
	// must deliver this CP-DATA downlink — its TC1*/TR1N supervision
	// is already armed, so a failed send is covered by the
	// retransmission path (TS 24.011 §5.3.2.2).
	NextSegment []byte
	// SegIndex / SegTotal describe NextSegment's position (1-based).
	SegIndex int
	SegTotal int
}

// Config wires a Dispatcher.
type Config struct {
	// State is the started platform/state (UDSF) client. Required.
	State *state.Client
	// Scheduler arms/cancels the persistent TC1*/TR1N timers.
	// Required — without a scheduler there is nothing to supervise;
	// the SMSF simply leaves the Dispatcher unwired.
	Scheduler fsm.Scheduler
	// Deliver retransmits the pending CP-DATA on TC1* expiry.
	// Required.
	Deliver DeliverFunc
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// Dispatcher runs the network-side SM-transaction FSM (see package
// doc). One instance per SMSF process; all state is in UDSF/etcd.
type Dispatcher struct {
	cfg Config
	pd  *fsm.PersistentDispatcher
}

// New builds a Dispatcher.
func New(cfg Config) (*Dispatcher, error) {
	if cfg.Scheduler == nil {
		return nil, errors.New("smtx: Config.Scheduler is nil")
	}
	if cfg.Deliver == nil {
		return nil, errors.New("smtx: Config.Deliver is nil")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	d := &Dispatcher{cfg: cfg}
	pd, err := fsm.NewPersistentDispatcher(fsm.PersistentConfig{
		State:       cfg.State,
		Realm:       realm,
		Storage:     storage,
		Codec:       Codec{},
		Handler:     d.handle,
		Initial:     &TxCtx{CPState: CPIdle, RPState: RPIdle},
		Scheduler:   cfg.Scheduler,
		ContentType: "application/json",
		DefaultTTL:  config.OperatorDuration("SMSF_TRANSACTION_TTL"),
	})
	if err != nil {
		return nil, fmt.Errorf("smtx: build PersistentDispatcher: %w", err)
	}
	d.pd = pd
	return d, nil
}

// StartMT records that the SMSF sent CP-DATA(RP-DATA) toward the UE:
// SMC-5G enters Wait for CP-ACK with TC1* running (TS 24.011
// §5.3.2.2) and the SMR enters Wait for RP-ACK with TR1N running
// (TS 24.011 §6.2.2.2). cpData is retained verbatim for TC1*
// retransmission.
func (d *Dispatcher) StartMT(ctx context.Context, supi string, ti, rpRef byte, cpData []byte) error {
	return d.StartMTSegments(ctx, supi, ti, rpRef, [][]byte{cpData})
}

// StartMTSegments is StartMT for a concatenated MT delivery
// (TS 23.040 §9.2.3.24.1): segments[0] is the in-flight CP-DATA
// (supervised exactly like StartMT's), segments[1:] are queued in the
// UDSF record and sent sequentially — the next one only after the
// previous segment's RP-ACK (each segment is an independent short
// message with its own CP/RP transaction; the RP reference increments
// per segment). Any abnormal end — CP-ERROR, RP-ERROR, TC1*/TR1N
// exhaustion — drops the queued remainder.
func (d *Dispatcher) StartMTSegments(ctx context.Context, supi string, ti, rpRef byte, segments [][]byte) error {
	if len(segments) == 0 {
		return errors.New("smtx: StartMTSegments: no segments")
	}
	return d.start(ctx, DirectionMT, supi, ti, rpRef, segments[0], segments[1:])
}

// StartMOAck records that the SMSF sent CP-DATA(RP-ACK) downlink for
// an MO short message: SMC-5G enters Wait for CP-ACK with TC1*
// running (TS 24.011 §5.3.2.2); no RP supervision — the MO RP
// transaction ended when the RP-ACK was generated (TS 24.011 §6.3.1).
func (d *Dispatcher) StartMOAck(ctx context.Context, supi string, ti, rpRef byte, cpData []byte) error {
	return d.start(ctx, DirectionMOAck, supi, ti, rpRef, cpData, nil)
}

func (d *Dispatcher) start(ctx context.Context, direction, supi string, ti, rpRef byte, cpData []byte, pending [][]byte) error {
	ev := fsm.Event{
		Type: EventCPDataSent,
		Data: map[string]any{
			FieldSUPI:      supi,
			FieldTI:        ti,
			FieldRPRef:     rpRef,
			FieldDirection: direction,
			FieldCPData:    cpData,
			FieldPending:   pending,
		},
	}
	if _, err := d.pd.Dispatch(ctx, KeyFor(direction, supi), ev); err != nil {
		return fmt.Errorf("smtx: start %s tx for %s: %w", direction, supi, err)
	}
	return nil
}

// OnCPAck routes the UE's CP-ACK. networkOriginated selects the
// transaction the ACK answers: true → the MT transaction (the TI flag
// in the UE's message is set for transactions the network originated,
// TS 24.011 §8.1.2 / TS 24.007); false → the MO RP-ACK transaction.
func (d *Dispatcher) OnCPAck(ctx context.Context, supi string, networkOriginated bool) (*Outcome, error) {
	direction := DirectionMOAck
	if networkOriginated {
		direction = DirectionMT
	}
	return d.dispatchOutcome(ctx, KeyFor(direction, supi), fsm.Event{Type: EventCPAck})
}

// OnCPError routes the UE's CP-ERROR (TS 24.011 §5.3.4): the
// transaction is aborted, TC1* (and TR1N) reset, and an error report
// logged toward SM-RL.
func (d *Dispatcher) OnCPError(ctx context.Context, supi string, networkOriginated bool, cause byte) (*Outcome, error) {
	direction := DirectionMOAck
	if networkOriginated {
		direction = DirectionMT
	}
	out, err := d.dispatchOutcome(ctx, KeyFor(direction, supi), fsm.Event{
		Type: EventCPError,
		Data: map[string]any{FieldCause: cause},
	})
	d.report(out)
	return out, err
}

// OnRPReply routes the UE's RP-ACK / RP-ERROR for the MT transaction
// (TS 24.011 §6.3.1 case a). ref is the RP-Message Reference the UE
// echoed; a mismatch is ignored as stale. The returned Outcome tells
// the caller whether to CP-ACK the UE's CP-DATA.
func (d *Dispatcher) OnRPReply(ctx context.Context, supi string, ack bool, ref, cause byte) (*Outcome, error) {
	evType := EventRPAck
	if !ack {
		evType = EventRPError
	}
	out, err := d.dispatchOutcome(ctx, KeyFor(DirectionMT, supi), fsm.Event{
		Type: evType,
		Data: map[string]any{FieldRPRef: ref, FieldCause: cause},
	})
	if out != nil && out.Kind == OutcomeComplete && out.Reason != "" {
		// RP-ERROR — report indication to SM-TL (TS 24.011 §6.3.1).
		d.cfg.Logger.Warn("smsf: MT SMS failed — report indication to SM-TL",
			"supi", supi, "reason", out.Reason)
	}
	return out, err
}

// Abort tears a transaction down after the CP-DATA never reached the
// AMF (lower-layer abort, TS 24.011 §5.3.4): record tombstoned,
// timers reset.
func (d *Dispatcher) Abort(ctx context.Context, direction, supi string) error {
	_, err := d.dispatchOutcome(ctx, KeyFor(direction, supi), fsm.Event{Type: EventAbort})
	return err
}

// OnTimerExpired is wired as the scheduler.Config.OnFire callback.
// Routes the expiry back through the PersistentDispatcher under the
// per-entity lock, then performs the resulting side effect —
// retransmission or error report — outside it. Stale fires (the
// transaction moved on or was tombstoned) resolve to OutcomeNone
// inside the Handler and are dropped here.
func (d *Dispatcher) OnTimerExpired(ctx context.Context, entityKey string, ev fsm.Event) {
	out, err := d.dispatchOutcome(ctx, entityKey, ev)
	if err != nil {
		d.cfg.Logger.Error("smsf: SM timer dispatch failed", "entity", entityKey, "err", err)
		return
	}
	if out == nil {
		return
	}
	switch out.Kind {
	case OutcomeRetransmit:
		// TS 24.011 §5.3.2.2 — retransmit the CP-DATA, Wait for
		// CP-ACK re-entered (the Handler already re-armed TC1*).
		if err := d.cfg.Deliver(ctx, out.SUPI, out.CPData); err != nil {
			// Leave the timer armed — the next TC1* fire retries or
			// exhausts the retransmission budget.
			d.cfg.Logger.Warn("smsf: CP-DATA retransmission failed",
				"supi", out.SUPI, "entity", entityKey, "err", err)
		} else {
			d.cfg.Logger.Info("smsf: CP-DATA retransmitted on TC1* expiry",
				"supi", out.SUPI, "entity", entityKey)
		}
	case OutcomeAbort:
		d.report(out)
	}
}

// report logs the abort as the error report toward SM-RL / SM-TL
// (TS 24.011 §5.3.2.2: "an error indication is passed to SM-RL";
// §6.3.1: "a report indication is passed to SM-TL"). The SMSF's
// SM-TL upstream (SMS-GMSC/IP-SM-GW) was answered synchronously at
// accept time, so the report surfaces as a structured error log.
func (d *Dispatcher) report(out *Outcome) {
	if out == nil || out.Kind != OutcomeAbort {
		return
	}
	d.cfg.Logger.Error("smsf: SM transaction aborted — error report to SM-RL/SM-TL",
		"supi", out.SUPI, "reason", out.Reason)
}

func (d *Dispatcher) dispatchOutcome(ctx context.Context, entityKey string, ev fsm.Event) (*Outcome, error) {
	reply, err := d.pd.Dispatch(ctx, entityKey, ev)
	if err != nil {
		return nil, err
	}
	out, _ := reply.(*Outcome)
	return out, nil
}

// --- FSM handler (pure: state × event → Action) ---

// handle is the fsm.Handler. It runs under the per-entity lock and
// must stay side-effect-free: effects travel out via Action.Reply
// (*Outcome). Every branch tolerates stale fires — an expiry or ACK
// for a state the transaction already left returns an empty Action.
func (d *Dispatcher) handle(st fsm.State, ev fsm.Event) fsm.Action {
	t, ok := st.(*TxCtx)
	if !ok {
		return fsm.Action{}
	}
	switch ev.Type {
	case EventCPDataSent:
		return d.handleCPDataSent(t, ev)
	case EventCPAck:
		return d.handleCPAck(t)
	case EventRPAck:
		return d.handleRPReply(t, ev, true)
	case EventRPError:
		return d.handleRPReply(t, ev, false)
	case EventCPError:
		return d.handleCPError(t, ev)
	case EventTC1StarExpired:
		return d.handleTC1StarExpired(t)
	case EventTR1NExpired:
		return d.handleTR1NExpired(t)
	case EventAbort:
		return d.handleAbort(t)
	}
	return fsm.Action{}
}

// handleCPDataSent — TS 24.011 §5.3.2.2: "the SMC-5G entity on the
// SMSF forwards the CP-DATA message to the N20 sublayer ... sets the
// timer TC1* and enters the Wait for CP-ACK state." For DirectionMT
// the SMR additionally enters Wait for RP-ACK and sets TR1N
// (TS 24.011 §6.2.2.2). A still-live prior transaction for the same
// key is superseded (same timer IDs — re-arming replaces).
func (d *Dispatcher) handleCPDataSent(t *TxCtx, ev fsm.Event) fsm.Action {
	direction := getStr(ev.Data, FieldDirection)
	next := &TxCtx{
		CPState:     CPWaitCPAck,
		RPState:     RPIdle,
		SUPI:        getStr(ev.Data, FieldSUPI),
		TI:          getByte(ev.Data, FieldTI),
		RPRef:       getByte(ev.Data, FieldRPRef),
		Direction:   direction,
		CPData:      getBytes(ev.Data, FieldCPData),
		Pending:     getByteSlices(ev.Data, FieldPending),
		LastEventAt: time.Now().UTC(),
	}
	if len(next.Pending) > 0 {
		next.SegIndex, next.SegTotal = 1, 1+len(next.Pending)
	}
	ops := []fsm.TimerOp{{
		ID:     TimerTC1Star,
		After:  timers.TC1Star,
		OnFire: fsm.Event{Type: EventTC1StarExpired},
	}}
	if direction == DirectionMT {
		next.RPState = RPWaitRPAck
		// TR1N value: TS 24.011 §10.1 bounds the M-named twin TR1M
		// (35–45 s); infra/timers.TR1M is the mid-point we run.
		ops = append(ops, fsm.TimerOp{
			ID:     TimerTR1N,
			After:  timers.TR1M,
			OnFire: fsm.Event{Type: EventTR1NExpired},
		})
	}
	return fsm.Action{Next: next, Timers: ops}
}

// handleCPAck — TS 24.011 §5.3.2.2: CP-ACK in Wait for CP-ACK resets
// TC1*; for CP-DATA(RP-DATA) the SMC-5G enters Wait for CP DATA, for
// CP-DATA(RP-ACK) it enters Idle. Outside Wait for CP-ACK the ACK is
// a duplicate/stale and ignored.
func (d *Dispatcher) handleCPAck(t *TxCtx) fsm.Action {
	if t.CPState != CPWaitCPAck {
		return fsm.Action{}
	}
	cancelTC1 := fsm.TimerOp{ID: TimerTC1Star, Cancel: true}
	if t.Direction == DirectionMOAck {
		// CP-ACK answering CP-DATA(RP-ACK) → Idle (tombstone).
		return fsm.Action{Next: fsm.Tombstone, Timers: []fsm.TimerOp{cancelTC1}}
	}
	next := *t
	next.CPState = CPWaitCPData
	next.CPData = nil // no further CP retransmission possible
	next.LastEventAt = time.Now().UTC()
	return fsm.Action{Next: &next, Timers: []fsm.TimerOp{cancelTC1}}
}

// handleRPReply — TS 24.011 §6.3.1 case a: an RP-ACK or RP-ERROR
// "containing the same reference number as the transmitted RP-DATA
// message" resets TR1N, passes a report indication to SM-TL, and the
// SMR enters Idle. TC1* is also reset: the CP-DATA carrying the reply
// doubles as the implicit CP-ACK when the explicit one was lost
// (TS 24.011 §5.3.4 — "the reception of CP-DATA may be interpreted as
// the reception of the awaited CP-ACK and CP-DATA message"). The
// reply's CP-DATA itself is acknowledged by the caller (SendCPAck)
// per TS 24.011 §5.3.2.2.
func (d *Dispatcher) handleRPReply(t *TxCtx, ev fsm.Event, ack bool) fsm.Action {
	if t.RPState != RPWaitRPAck {
		return fsm.Action{Reply: &Outcome{Kind: OutcomeNone}}
	}
	if ref := getByte(ev.Data, FieldRPRef); ref != t.RPRef {
		// Stale reply for a superseded transaction — ignore.
		return fsm.Action{Reply: &Outcome{Kind: OutcomeNone}}
	}
	out := &Outcome{Kind: OutcomeComplete, SUPI: t.SUPI, TI: t.TI, SendCPAck: true}
	if !ack {
		// A failed segment aborts the queued remainder — the
		// concatenated message cannot complete without it.
		out.Reason = fmt.Sprintf("RP-ERROR cause #%d%s",
			getByte(ev.Data, FieldCause), abandonedSuffix(t))
		return fsm.Action{
			Next: fsm.Tombstone,
			Timers: []fsm.TimerOp{
				{ID: TimerTR1N, Cancel: true},
				{ID: TimerTC1Star, Cancel: true},
			},
			Reply: out,
		}
	}
	if len(t.Pending) > 0 {
		// Advance the concatenated MT sequence (TS 23.040
		// §9.2.3.24.1 — each segment an independent short message):
		// pop the next CP-DATA, bump the RP reference (TS 24.011
		// §8.2.3), and start its transaction — SMC-5G Wait for CP-ACK
		// with TC1* (TS 24.011 §5.3.2.2), SMR Wait for RP-ACK with
		// TR1N (TS 24.011 §6.2.2.2). Re-arming replaces the timers
		// just consumed (same IDs). The caller sends
		// Outcome.NextSegment outside the lock.
		next := &TxCtx{
			CPState:     CPWaitCPAck,
			RPState:     RPWaitRPAck,
			SUPI:        t.SUPI,
			TI:          t.TI,
			RPRef:       t.RPRef + 1,
			Direction:   DirectionMT,
			CPData:      t.Pending[0],
			Pending:     t.Pending[1:],
			SegIndex:    t.SegIndex + 1,
			SegTotal:    t.SegTotal,
			LastEventAt: time.Now().UTC(),
		}
		out.NextSegment = next.CPData
		out.SegIndex, out.SegTotal = next.SegIndex, next.SegTotal
		return fsm.Action{
			Next: next,
			Timers: []fsm.TimerOp{
				{ID: TimerTC1Star, After: timers.TC1Star, OnFire: fsm.Event{Type: EventTC1StarExpired}},
				{ID: TimerTR1N, After: timers.TR1M, OnFire: fsm.Event{Type: EventTR1NExpired}},
			},
			Reply: out,
		}
	}
	return fsm.Action{
		Next: fsm.Tombstone,
		Timers: []fsm.TimerOp{
			{ID: TimerTR1N, Cancel: true},
			{ID: TimerTC1Star, Cancel: true},
		},
		Reply: out,
	}
}

// abandonedSuffix annotates an abnormal-end reason with the number of
// queued concatenated segments dropped with the transaction.
func abandonedSuffix(t *TxCtx) string {
	if len(t.Pending) == 0 {
		return ""
	}
	return fmt.Sprintf("; %d queued concatenated segment(s) abandoned", len(t.Pending))
}

// handleCPError — TS 24.011 §5.3.4: on reception of a CP-ERROR an
// error indication is passed to SM-RL and the SMC entity enters the
// Idle state; "In all cases, if the timer TC1* is running, it is
// reset." The SMR sees this as an error indication from the
// CM-sublayer (TS 24.011 §6.3.1 case b) — TR1N reset, report, Idle.
func (d *Dispatcher) handleCPError(t *TxCtx, ev fsm.Event) fsm.Action {
	if t.idle() {
		return fsm.Action{}
	}
	return fsm.Action{
		Next: fsm.Tombstone,
		Timers: []fsm.TimerOp{
			{ID: TimerTC1Star, Cancel: true},
			{ID: TimerTR1N, Cancel: true},
		},
		Reply: &Outcome{
			Kind:   OutcomeAbort,
			SUPI:   t.SUPI,
			Reason: fmt.Sprintf("CP-ERROR cause #%d%s", getByte(ev.Data, FieldCause), abandonedSuffix(t)),
		},
	}
}

// handleTC1StarExpired — TS 24.011 §5.3.2.2: "If the timer TC1*
// expires in the Wait for CP-ACK state, the CP-DATA message is
// retransmitted and the state Wait for CP-ACK is re-entered. The
// maximum number of CP-DATA message re-transmissions is an
// implementation option but shall be either 1, 2 or 3. If the timer
// TC1* expires after the maximum number of retransmission attempts,
// an error indication is passed to SM-RL. The Idle state is then
// entered." The abort also resets TR1N: the SMR treats the CP give-up
// as an error indication from the CM-sublayer (TS 24.011 §6.3.1
// case b). A fire outside Wait for CP-ACK is stale and ignored.
func (d *Dispatcher) handleTC1StarExpired(t *TxCtx) fsm.Action {
	if t.CPState != CPWaitCPAck {
		return fsm.Action{}
	}
	if t.CPRetrans < timers.SMSCPMaxRetransmit {
		next := *t
		next.CPRetrans++
		next.LastEventAt = time.Now().UTC()
		return fsm.Action{
			Next: &next,
			Timers: []fsm.TimerOp{{
				ID:     TimerTC1Star,
				After:  timers.TC1Star,
				OnFire: fsm.Event{Type: EventTC1StarExpired},
			}},
			Reply: &Outcome{Kind: OutcomeRetransmit, SUPI: t.SUPI, TI: t.TI, CPData: t.CPData},
		}
	}
	return fsm.Action{
		Next:   fsm.Tombstone,
		Timers: []fsm.TimerOp{{ID: TimerTR1N, Cancel: true}},
		Reply: &Outcome{
			Kind: OutcomeAbort,
			SUPI: t.SUPI,
			Reason: fmt.Sprintf("TC1* expired after %d retransmissions — no CP-ACK from UE%s",
				t.CPRetrans, abandonedSuffix(t)),
		},
	}
}

// handleTR1NExpired — TS 24.011 §6.3.1 case c: on TR1* expiry "a
// request to abort the CM-connection is passed to the CM-sublayer, a
// report indication is passed to SM-TL, and the SMR entity enters the
// Idle state." The CM-connection abort also stops any pending CP
// retransmission (TC1* reset, TS 24.011 §5.3.4 — "In all cases, if
// the timer TC1* is running, it is reset"). A fire outside Wait for
// RP-ACK is stale and ignored.
func (d *Dispatcher) handleTR1NExpired(t *TxCtx) fsm.Action {
	if t.RPState != RPWaitRPAck {
		return fsm.Action{}
	}
	return fsm.Action{
		Next:   fsm.Tombstone,
		Timers: []fsm.TimerOp{{ID: TimerTC1Star, Cancel: true}},
		Reply: &Outcome{
			Kind:   OutcomeAbort,
			SUPI:   t.SUPI,
			Reason: "TR1N expired — no RP-ACK/RP-ERROR from UE" + abandonedSuffix(t),
		},
	}
}

// handleAbort — lower-layer abort (the CP-DATA never left the SMSF):
// TS 24.011 §5.3.4 Lower Layer Abort — error indication to SM-RL,
// Idle, timers reset.
func (d *Dispatcher) handleAbort(t *TxCtx) fsm.Action {
	if t.idle() {
		return fsm.Action{}
	}
	return fsm.Action{
		Next: fsm.Tombstone,
		Timers: []fsm.TimerOp{
			{ID: TimerTC1Star, Cancel: true},
			{ID: TimerTR1N, Cancel: true},
		},
	}
}

// --- event-data accessors ---

func getStr(data map[string]any, key string) string {
	if v, ok := data[key].(string); ok {
		return v
	}
	return ""
}

func getByte(data map[string]any, key string) byte {
	switch v := data[key].(type) {
	case byte:
		return v
	case int:
		return byte(v)
	case float64: // JSON round trip (etcd-persisted OnFire events)
		return byte(v)
	}
	return 0
}

func getBytes(data map[string]any, key string) []byte {
	if v, ok := data[key].([]byte); ok {
		return v
	}
	return nil
}

func getByteSlices(data map[string]any, key string) [][]byte {
	if v, ok := data[key].([][]byte); ok {
		return v
	}
	return nil
}
