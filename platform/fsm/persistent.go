// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package fsm

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// PersistentDispatcher runs Handlers whose entity state lives in the
// UDSF (TS 29.598) rather than in process memory. Each Dispatch call
// loads the entity record, runs Handler under a per-entity in-process
// lock, persists the new state, and arms / cancels any TimerOps the
// Handler returned via the attached Scheduler.
//
// The Handler signature is the SAME as the in-process Machine —
// (State, Event) → Action — so a single rule set can be exercised
// from either runtime in tests. See doc.go for the rationale.
//
// # Concurrency
//
// Within a single pod, two events targeting the same entityKey are
// serialised by a keyed mutex (refcounted so unused keys do not leak).
//
// Cross-pod serialisation is the caller's responsibility. For the AMF
// the gNB pins each UE's NGAP/NAS traffic to a specific AMF replica
// via SCTP-association affinity (see docs/implementation-plan.md
// Phase 3 — "StatefulSet, not Deployment" + "Headless Service"). The
// failover boundary, where a peer AMF picks up after pod death, is
// handled by **idempotent GMM procedures** (Phase 3 task 3); the
// brief overlap window where two pods might both touch the same UE
// is therefore safe by construction, not by lock.
//
// # Cross-entity emit
//
// Action.Emit is intentionally unsupported by the persistent runtime
// in this commit: emitting events back through Dispatch for the same
// entity under its own lock would deadlock, and emitting for other
// entities requires an outbound queue + cross-pod fan-out story that
// is not yet specified. Until that lands, a Handler that returns a
// non-empty Action.Emit produces ErrEmitUnsupported.
type PersistentDispatcher struct {
	cfg PersistentConfig

	locks sync.Mutex
	keyed map[string]*entityLock
}

// StateCodec marshals the caller's State type into the bytes stored
// in a UDSF Block, and back. JSON is the obvious choice; protobuf or
// a fixed binary encoding is equally valid. The dispatcher never
// inspects the bytes.
type StateCodec interface {
	Marshal(State) ([]byte, error)
	Unmarshal([]byte) (State, error)
}

// Scheduler arms / cancels persistent TimerOps. The persistent
// scheduler keeps timer records in UDSF (so they survive pod death)
// and dispatches OnFire events through a leader-elected tick worker.
// A PersistentDispatcher without a Scheduler rejects any non-empty
// Action.Timers with ErrSchedulerRequired.
type Scheduler interface {
	Arm(ctx context.Context, entityKey string, op TimerOp) error
}

// PersistentConfig wires a PersistentDispatcher.
//
//   - State / Realm / Storage choose the UDSF location: records land
//     at /{Realm}/{Storage}/records/{entityKey}. State must already
//     be Started (lifecycle.Component); the dispatcher does not own
//     its lifecycle.
//   - Codec must round-trip the caller's State type. The dispatcher
//     uses Marshal on write and Unmarshal on read.
//   - Handler is the rule set. Reuses the Machine signature so the
//     same handler can be unit-tested in-process and integration-
//     tested against UDSF without code changes.
//   - Initial is returned to the Handler on the first Dispatch for a
//     given entityKey (when UDSF has no record yet). Persistence is
//     lazy: a record is only created if the Handler's Action.Next
//     differs from Initial (so a Handler that decides "this event
//     does not concern me" leaves the UDSF untouched).
//   - Scheduler is optional; only required if the Handler emits
//     Action.Timers.
//   - ContentType, if non-empty, is recorded on each Block written
//     (advisory per TS 29.598 §6.1.2.2). "application/json" is
//     conventional for JSON codecs.
//   - DefaultTTL, if non-zero, applies a sliding expiry: every PUT
//     sets Record.TTL to now+DefaultTTL, so idle entities age out.
//     Zero = no TTL (record persists until explicit Tombstone).
type PersistentConfig struct {
	State       *state.Client
	Realm       string
	Storage     string
	Codec       StateCodec
	Handler     Handler
	Initial     State
	Scheduler   Scheduler
	ContentType string
	DefaultTTL  time.Duration
}

// Validate checks the required fields. Called by NewPersistentDispatcher.
func (c PersistentConfig) Validate() error {
	if c.State == nil {
		return errors.New("fsm: PersistentConfig.State is nil")
	}
	if c.Realm == "" {
		return errors.New("fsm: PersistentConfig.Realm is empty")
	}
	if c.Storage == "" {
		return errors.New("fsm: PersistentConfig.Storage is empty")
	}
	if c.Codec == nil {
		return errors.New("fsm: PersistentConfig.Codec is nil")
	}
	if c.Handler == nil {
		return errors.New("fsm: PersistentConfig.Handler is nil")
	}
	if c.Initial == nil {
		return errors.New("fsm: PersistentConfig.Initial is nil")
	}
	return nil
}

// Sentinel errors.
var (
	// ErrEmitUnsupported is returned by Dispatch when the Handler's
	// Action.Emit is non-empty. See type-level docs.
	ErrEmitUnsupported = errors.New("fsm: persistent dispatcher does not support Action.Emit")

	// ErrSchedulerRequired is returned by Dispatch when the Handler
	// returns Action.Timers but no Scheduler is attached.
	ErrSchedulerRequired = errors.New("fsm: Handler returned Timers but no Scheduler is configured")

	// ErrEntityKeyEmpty is returned by Dispatch for an empty entityKey.
	ErrEntityKeyEmpty = errors.New("fsm: entityKey is empty")
)

// tombstone is the sentinel returned as Action.Next to request entity
// deletion. Exposed as Tombstone below.
type tombstone struct{}

func (tombstone) String() string { return "<tombstone>" }

// Tombstone, when returned by a Handler as Action.Next, causes the
// dispatcher to DELETE the entity's UDSF record instead of PUTting an
// update. Useful for terminal protocol states (e.g. 5GMM-DEREGISTERED
// after deregister-accept ack).
var Tombstone State = tombstone{}

// NewPersistentDispatcher builds and validates a dispatcher.
func NewPersistentDispatcher(cfg PersistentConfig) (*PersistentDispatcher, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &PersistentDispatcher{
		cfg:   cfg,
		keyed: make(map[string]*entityLock),
	}, nil
}

// Dispatch is the only entry point. It:
//
//  1. Acquires a per-entity in-process lock (keyed by entityKey).
//  2. Loads the entity record from UDSF; on ErrNotFound substitutes
//     cfg.Initial.
//  3. Calls Handler(state, ev) → Action under the lock.
//  4. If Action.Next is Tombstone → DELETE the UDSF record.
//     Else if Action.Next differs from the loaded state (by encoded
//     bytes) → PUT the new state to UDSF.
//     Else → no UDSF write (handler observed without mutating).
//  5. Calls Scheduler.Arm for each TimerOp. If TimerOps were emitted
//     but no Scheduler is configured, returns ErrSchedulerRequired
//     AFTER state persistence (so the state change is not lost — the
//     misconfiguration is the caller's bug, not a data-loss event).
//  6. Returns Action.Reply. If ev.Reply was non-nil, also writes the
//     reply to the channel (compatible with the in-process Machine
//     contract).
//
// Errors from steps 1–4 are returned without persistence; step-5
// errors are aggregated and returned after the state write.
func (d *PersistentDispatcher) Dispatch(ctx context.Context, entityKey string, ev Event) (any, error) {
	if entityKey == "" {
		return nil, ErrEntityKeyEmpty
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	d.acquire(entityKey)
	defer d.release(entityKey)

	loadedBytes, loadedState, err := d.load(ctx, entityKey)
	if err != nil {
		return nil, err
	}

	act := d.cfg.Handler(loadedState, ev)

	if err := d.persist(ctx, entityKey, loadedBytes, act); err != nil {
		return nil, err
	}

	if err := d.applyTimers(ctx, entityKey, act); err != nil {
		// Reply is still delivered even on scheduler error — the
		// state transition succeeded; the caller asked for a result.
		d.deliverReply(ev, act.Reply)
		return act.Reply, err
	}

	if len(act.Emit) > 0 {
		d.deliverReply(ev, act.Reply)
		return act.Reply, ErrEmitUnsupported
	}

	d.deliverReply(ev, act.Reply)
	return act.Reply, nil
}

// load fetches the record from UDSF. If absent, returns the encoded
// Initial state (so the empty-vs-Initial comparison in persist
// correctly suppresses a no-op write on the first event that doesn't
// mutate state).
func (d *PersistentDispatcher) load(ctx context.Context, entityKey string) ([]byte, State, error) {
	rec, err := d.cfg.State.GetRecord(ctx, d.cfg.Realm, d.cfg.Storage, entityKey)
	switch {
	case err == nil:
		st, decErr := d.cfg.Codec.Unmarshal(rec.Body)
		if decErr != nil {
			return nil, nil, fmt.Errorf("fsm: decode state for %q: %w", entityKey, decErr)
		}
		return rec.Body, st, nil
	case errors.Is(err, state.ErrNotFound):
		initBytes, encErr := d.cfg.Codec.Marshal(d.cfg.Initial)
		if encErr != nil {
			return nil, nil, fmt.Errorf("fsm: encode Initial: %w", encErr)
		}
		return initBytes, d.cfg.Initial, nil
	default:
		return nil, nil, fmt.Errorf("fsm: load %q: %w", entityKey, err)
	}
}

// persist applies the state side of Action: Tombstone → DELETE,
// new-encoded-bytes-differ → PUT, else no-op.
func (d *PersistentDispatcher) persist(ctx context.Context, entityKey string, loadedBytes []byte, act Action) error {
	if act.Next == nil {
		return nil
	}
	if _, isTomb := act.Next.(tombstone); isTomb {
		if err := d.cfg.State.DeleteRecord(ctx, d.cfg.Realm, d.cfg.Storage, entityKey); err != nil {
			return fmt.Errorf("fsm: delete %q: %w", entityKey, err)
		}
		return nil
	}
	nextBytes, err := d.cfg.Codec.Marshal(act.Next)
	if err != nil {
		return fmt.Errorf("fsm: encode Next for %q: %w", entityKey, err)
	}
	if bytesEqual(loadedBytes, nextBytes) {
		// No-op write: same encoded state. Suppress UDSF traffic.
		return nil
	}
	rec := state.Record{
		Body:        nextBytes,
		ContentType: d.cfg.ContentType,
	}
	if d.cfg.DefaultTTL > 0 {
		rec.TTL = time.Now().Add(d.cfg.DefaultTTL)
	}
	if err := d.cfg.State.PutRecord(ctx, d.cfg.Realm, d.cfg.Storage, entityKey, rec); err != nil {
		return fmt.Errorf("fsm: put %q: %w", entityKey, err)
	}
	return nil
}

func (d *PersistentDispatcher) applyTimers(ctx context.Context, entityKey string, act Action) error {
	if len(act.Timers) == 0 {
		return nil
	}
	if d.cfg.Scheduler == nil {
		return ErrSchedulerRequired
	}
	for _, op := range act.Timers {
		if err := d.cfg.Scheduler.Arm(ctx, entityKey, op); err != nil {
			return fmt.Errorf("fsm: arm timer %q for %q: %w", op.ID, entityKey, err)
		}
	}
	return nil
}

func (d *PersistentDispatcher) deliverReply(ev Event, reply any) {
	if ev.Reply == nil {
		return
	}
	select {
	case ev.Reply <- reply:
	default:
		// Buffer should be 1; if full the caller set it up wrong.
		// Match the in-process Machine's behaviour: silent drop.
	}
}

// --- per-entity keyed lock ---

type entityLock struct {
	mu       sync.Mutex
	refcount int
}

func (d *PersistentDispatcher) acquire(key string) {
	d.locks.Lock()
	el, ok := d.keyed[key]
	if !ok {
		el = &entityLock{}
		d.keyed[key] = el
	}
	el.refcount++
	d.locks.Unlock()
	el.mu.Lock()
}

func (d *PersistentDispatcher) release(key string) {
	d.locks.Lock()
	el := d.keyed[key]
	el.mu.Unlock()
	el.refcount--
	if el.refcount == 0 {
		delete(d.keyed, key)
	}
	d.locks.Unlock()
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
