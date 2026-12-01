// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import (
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// DefaultShards is the shard count. 64 is chosen so that a busy NF
// spreads across cores without the per-shard goroutine count becoming
// noise: a shard is a goroutine blocked on a timer, so idle shards are
// free, and 64 keeps lock contention negligible up to very high arm
// rates.
const DefaultShards = 64

// DefaultFireTimeout caps one OnFire dispatch. It matches the etcd
// scheduler's semantics: the wheel moves on regardless of completion.
//
// It is NOT what protects a shard's other timers from a slow handler —
// an earlier version of this comment claimed that, and it was wrong by
// up to a whole FireTimeout. Dispatch runs on its own goroutine per
// shard (see shard.fireCh), which is what actually keeps the clock
// free; this budget only bounds how long ONE handler is waited on.
var DefaultFireTimeout = config.OperatorDuration("TIMERWHEEL_FIRE_TIMEOUT")

// DefaultDispatchQueue is the per-shard clock-to-dispatch handoff
// depth. Small on purpose: its job is to absorb a burst of
// simultaneous deadlines, not to hide a handler that cannot keep up.
const DefaultDispatchQueue = 256

// DefaultRecoverRate caps recovery re-arming, in timers per second.
const DefaultRecoverRate = 5000

// FireFunc dispatches an expired timer. Signature matches
// platform/scheduler.FireFunc so the two are interchangeable.
type FireFunc func(ctx context.Context, entityKey string, ev fsm.Event)

// Store is the durable record surface — the narrow slice of
// platform/state.Client the wheel needs. Keeping it an interface means
// the wheel has no dependency on the UDSF client, and tests need no
// server.
type Store interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, body []byte) error
	GetRecord(ctx context.Context, realm, storage, recordID string) ([]byte, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
	ListRecords(ctx context.Context, realm, storage string) (map[string][]byte, error)
}

// RederiveFunc rebuilds derived timers. It is handed an arm function
// that already knows about shard ownership, so the NF walking its
// records does not have to. Returns how many it armed.
type RederiveFunc func(ctx context.Context, arm DerivedArmFunc) (int, error)

// DerivedArmFunc arms one derived timer at an ABSOLUTE deadline, and
// reports whether it was accepted. false means this instance does not
// own the timer's shard — the caller should keep walking rather than
// treat it as an error.
//
// Absolute, not a duration: the whole point of a derived timer is that
// its deadline comes from persisted state, and converting to a
// remaining duration at the call site is how a recovery silently
// extends every timer by the length of the outage.
type DerivedArmFunc func(entityKey, timerID string, deadline time.Time, ev fsm.Event) bool

// Owner decides whether this instance fires a given shard's timers.
//
// The wheel asks; it never coordinates. A membership layer (etcd
// leases, a hash ring, a StatefulSet ordinal) answers. That is what
// keeps consensus off the timer path — see the package doc.
type Owner interface {
	Owns(shard int) bool
}

// EpochOwner is an Owner that also reports a MEMBERSHIP EPOCH: a
// counter this instance bumps whenever the shard map changes.
//
// # WHY AN EPOCH FIXES ARM-AWAY-FROM-THE-OWNER
//
// An arm lands on whichever instance handles the procedure, while
// ownership is a hash of the entity key — so an instance routinely arms
// timers for shards it does not own. With a plain Owner those expiries
// are dropped at fire time and their durable record waits for the
// owner's next recovery, which under membership means the next
// membership CHANGE. For a 6-second NAS supervision timer, firing
// whenever membership next changes is indistinguishable from never.
//
// But look at what the ownership check is actually for: it stops a
// timer firing twice after a REASSIGNMENT, because the new owner may
// have recovered the same record. Absent a reassignment, the armer is
// the only instance holding that timer — peers only ever obtain it by
// recovering, and recovery happens on a membership change. So:
//
//	own the shard                    -> fire (unchanged)
//	epoch unchanged since the arm    -> fire: no reassignment has
//	                                    happened, so nobody else can
//	                                    have this timer
//	epoch moved and not the owner    -> drop: the new owner may hold it
//
// Ownership therefore governs RECOVERED timers, which is the only path
// by which two instances can hold one timer, and a live timer is fired
// by whoever armed it. No routing, no RPC, and nothing new on the arm
// path — which is the point, at millions of arms per second.
//
// The residual window is epoch propagation: an instance that has not
// yet seen a membership change can fire an off-owner timer that the new
// owner has already recovered. It is bounded by the membership watch's
// latency and is irreducible without consensus on the timer path, which
// is the one thing this package exists to avoid. It applies ONLY to
// timers armed away from their owner — which today do not fire at all.
//
// An Owner that does not implement this stays on the conservative rule
// (own it or drop it), so nothing changes for OwnAll or for a fixed
// assignment.
type EpochOwner interface {
	Owner
	// Epoch increases whenever this instance's shard map changes. Its
	// absolute value is meaningless and is never compared across
	// instances — only against the epoch stamped on a timer here.
	Epoch() uint64
}

// OwnAll is the default Owner: this instance fires everything it armed.
type OwnAll struct{}

// Owns implements Owner.
func (OwnAll) Owns(int) bool { return true }

// Config wires a Wheel.
type Config struct {
	// Fire dispatches expired timers. Required.
	Fire FireFunc

	// Shards defaults to DefaultShards.
	Shards int

	// FireTimeout defaults to DefaultFireTimeout.
	FireTimeout time.Duration

	// Owner defaults to OwnAll.
	Owner Owner

	// Store, Realm and Storage enable DURABILITY. All three empty
	// leaves the wheel in-memory only — correct for timers whose loss
	// on restart is acceptable, and a deliberate choice rather than an
	// oversight, so it is spelled out at the call site.
	Store   Store
	Realm   string
	Storage string

	// IsDerived marks timer IDs whose deadline is a pure FUNCTION of
	// state the NF already persists, so the wheel must not persist them
	// a second time. nil ⇒ nothing is derived and every timer is
	// durable, which is the previous behaviour exactly.
	//
	// See doc.go, "DERIVED TIMERS", for why this class exists: at 500M
	// the AMF's reachability timers are one durable write per idle
	// transition — the single largest write in the core — and every one
	// of them re-records a deadline the UE context already implies.
	//
	// A derived timer costs nothing to arm, nothing to cancel and
	// nothing to fire. It is rebuilt by Rederive.
	IsDerived func(timerID string) bool

	// Rederive rebuilds the derived timers this instance owns. Called
	// from Recover, so Start and every membership takeover pick them up
	// on the same path the durable ones use.
	//
	// It is NOT a second recovery scan on top of the durable one: it
	// REPLACES that scan for the timers it covers. The NF walks records
	// it was going to have to walk anyway, and the write load those
	// timers used to generate is gone.
	Rederive RederiveFunc

	// DispatchQueue bounds the per-shard handoff between the clock and
	// the dispatch goroutine. Defaults to DefaultDispatchQueue.
	//
	// It is deliberately BOUNDED. An unbounded queue would let a
	// stalled handler accumulate due timers until the process dies of
	// memory, and would report the wheel as healthy the whole way
	// down. A full queue blocks the clock, which is the truthful
	// statement that expiries are late, and it is visible on
	// /saturation as dispatch-queue.
	DispatchQueue int

	// RecoverInterval re-runs Recover periodically. 0 (the default)
	// runs it only at Start and on a membership change.
	//
	// It exists for one case: a timer armed on an instance that does not
	// own its shard is not fired there, and its durable record then
	// waits for the OWNER to recover — which, under membership, happens
	// only when membership itself changes. A periodic pass bounds that
	// wait.
	//
	// Off by default because it is a real cost, and affordable at all
	// only because recovery became O(owned) when storage went
	// shard-scoped: before that, this knob would have re-read the whole
	// estate on a timer. Turn it on when NotOwned is non-zero and the
	// arms cannot be routed to the owner instead.
	RecoverInterval time.Duration

	// RecoverRate caps how many recovered timers are re-armed per
	// second. 0 uses DefaultRecoverRate; a negative value disables the
	// cap (a small deployment recovering a handful of timers should
	// not wait).
	//
	// WHY RECOVERY NEEDS A CAP. A deadline already in the past fires
	// IMMEDIATELY, which is right — a supervision timer that expired
	// during an outage still has to expire. But a shard taken over
	// after a pod loss can hold millions of them, and firing all of
	// them at once aims a self-inflicted storm at a core that is
	// already one instance down. The cap spreads the catch-up instead.
	RecoverRate int

	Logger *slog.Logger
}

// Wheel is a sharded timer wheel. It satisfies fsm.Scheduler.
type Wheel struct {
	cfg    Config
	log    *slog.Logger
	shards []*shard

	// epochOwner is cfg.Owner when it reports a membership epoch, else
	// nil — in which case the conservative own-it-or-drop-it rule
	// applies, exactly as before.
	epochOwner EpochOwner

	// paceSeq allocates the next past-due catch-up slot. Shared by the
	// durable and derived recovery paths so a takeover that rebuilds
	// both does not fire two backlogs at the same instants.
	paceSeq atomic.Int64

	// notOwned counts expiries dropped at the ownership check.
	//
	// Non-zero means timers were armed on an instance that does not
	// own their shard. Those are not fired here — correctly, or a
	// reassignment would double-fire — and their durable record waits
	// for the owner's next recovery, which under membership only
	// happens on a membership change. So a steadily rising count is a
	// deployment saying its arms are not landing on the owner. See
	// docs/TIMER-INFRASTRUCTURE-AUDIT.md §4.7.
	notOwned atomic.Int64

	mu      sync.RWMutex
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// New builds a Wheel. Start begins firing.
func New(cfg Config) (*Wheel, error) {
	if cfg.Fire == nil {
		return nil, errors.New("timerwheel: Fire is required")
	}
	if cfg.Shards <= 0 {
		cfg.Shards = DefaultShards
	}
	if cfg.FireTimeout <= 0 {
		cfg.FireTimeout = DefaultFireTimeout
	}
	if cfg.DispatchQueue <= 0 {
		cfg.DispatchQueue = DefaultDispatchQueue
	}
	if cfg.RecoverRate == 0 {
		cfg.RecoverRate = DefaultRecoverRate
	}
	if cfg.Owner == nil {
		cfg.Owner = OwnAll{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	// Durability is all-or-nothing: a half-configured store would
	// persist to a place nothing reads back, which looks durable and
	// is not.
	anyDur := cfg.Store != nil || cfg.Realm != "" || cfg.Storage != ""
	allDur := cfg.Store != nil && cfg.Realm != "" && cfg.Storage != ""
	if anyDur && !allDur {
		return nil, errors.New("timerwheel: Store, Realm and Storage must be set together")
	}

	w := &Wheel{cfg: cfg, log: cfg.Logger}
	if eo, ok := cfg.Owner.(EpochOwner); ok {
		w.epochOwner = eo
	}
	w.shards = make([]*shard, cfg.Shards)
	for i := range w.shards {
		w.shards[i] = newShard(i, cfg.DispatchQueue)
	}
	return w, nil
}

// Name implements lifecycle.Component.
func (w *Wheel) Name() string { return "timerwheel" }

// Start launches one goroutine per shard.
func (w *Wheel) Start(ctx context.Context) error {
	w.mu.Lock()
	if w.started {
		w.mu.Unlock()
		return errors.New("timerwheel: Start called twice")
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	w.cancel, w.started = cancel, true
	w.mu.Unlock()

	for _, s := range w.shards {
		w.wg.Add(2)
		go func(s *shard) {
			defer w.wg.Done()
			w.runShard(runCtx, s)
		}(s)
		go func(s *shard) {
			defer w.wg.Done()
			w.runDispatch(runCtx, s)
		}(s)
	}
	// RECOVER ON START. A restarting instance must pick up the
	// deadlines it had armed, or every supervision timer in flight at
	// the moment of the restart is silently lost and whatever it was
	// supervising hangs until some other timeout notices. Failure here
	// is logged and not fatal: coming up WITHOUT the old timers is
	// strictly better than not coming up.
	// Derived timers need recovery just as much as durable ones and
	// have no store to gate on — a wheel carrying only derived timers
	// would otherwise come up with no supervision at all.
	if w.durable() || w.cfg.Rederive != nil {
		if n, rerr := w.Recover(runCtx); rerr != nil {
			w.log.Error("timerwheel: recovery failed — starting without prior timers",
				"err", rerr)
		} else if n > 0 {
			w.log.Info("timerwheel: recovered", "timers", n)
		}
	}
	if w.cfg.RecoverInterval > 0 {
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			w.runPeriodicRecover(runCtx)
		}()
	}
	w.log.Info("timerwheel: started", "shards", len(w.shards),
		"durable", w.durable())
	return nil
}

// Stop halts every shard. Armed timers are NOT fired on the way out —
// they are either durable (and reloaded by whoever takes the shard) or
// they were declared expendable by leaving the store unset.
func (w *Wheel) Stop(context.Context) error {
	w.mu.Lock()
	if !w.started {
		w.mu.Unlock()
		return nil
	}
	w.started = false
	cancel := w.cancel
	w.mu.Unlock()

	cancel()
	for _, s := range w.shards {
		s.wake()
	}
	w.wg.Wait()
	return nil
}

// Check implements the health contract. The wheel is a memory
// structure, so this is a cached state read and never blocks — the
// property health.Registry needs.
func (w *Wheel) Check(context.Context) error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if !w.started {
		return errors.New("timerwheel: not started")
	}
	return nil
}

// epoch is this instance's current membership epoch, or 0 when the
// Owner does not report one.
func (w *Wheel) epoch() uint64 {
	if w.epochOwner == nil {
		return 0
	}
	return w.epochOwner.Epoch()
}

// mayFire decides whether this instance is entitled to dispatch an
// expiry. See EpochOwner for why "I armed it and nothing has been
// reassigned since" is as safe as owning the shard.
func (w *Wheel) mayFire(shardIdx int, e *entry) bool {
	if w.cfg.Owner.Owns(shardIdx) {
		return true
	}
	if w.epochOwner == nil {
		return false
	}
	return e.epoch == w.epochOwner.Epoch()
}

func (w *Wheel) durable() bool { return w.cfg.Store != nil }

// isDerived reports whether a timer ID is reconstructible from other
// persisted state, and therefore must NOT be written to the store.
func (w *Wheel) isDerived(timerID string) bool {
	return w.cfg.IsDerived != nil && w.cfg.IsDerived(timerID)
}

// persistent reports whether this specific timer gets a durable
// record: the wheel must be durable AND the timer must not be derived.
func (w *Wheel) persistent(timerID string) bool {
	return w.durable() && !w.isDerived(timerID)
}

// shardFor maps an entity to its shard. FNV-1a over the entity key, so
// every timer for one UE shares a shard and therefore a lock — two UEs
// never contend, and one UE's timers are handled in arm order.
func (w *Wheel) shardFor(entityKey string) *shard {
	return w.shards[w.shardIndexFor(entityKey)]
}

// shardIndexFor is shardFor's answer as an index, for the places that
// need to ask the Owner about a shard rather than push onto it.
func (w *Wheel) shardIndexFor(entityKey string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(entityKey))
	return int(h.Sum32()) % len(w.shards)
}

// Arm implements fsm.Scheduler. Arming is a heap push under the
// shard's lock plus, when durable, one write to the sharded store —
// no consensus, no fsync barrier, no global lock.
//
// Re-arming an existing (entityKey, ID) REPLACES it, matching the etcd
// scheduler's upsert semantics: a retried procedure must not leave two
// timers racing to fire.
func (w *Wheel) Arm(ctx context.Context, entityKey string, op fsm.TimerOp) error {
	if entityKey == "" {
		return errors.New("timerwheel: entityKey is empty")
	}
	if op.ID == "" {
		return errors.New("timerwheel: TimerOp.ID is empty")
	}
	if op.Cancel {
		return w.Cancel(ctx, entityKey, op.ID)
	}

	deadline := time.Now().Add(op.After)
	s := w.shardFor(entityKey)
	s.upsert(&entry{
		entityKey: entityKey,
		id:        op.ID,
		deadline:  deadline,
		ev:        op.OnFire,
		epoch:     w.epoch(),
	})

	if w.persistent(op.ID) {
		if err := w.persist(ctx, entityKey, op.ID, deadline, op.OnFire); err != nil {
			// The in-memory timer stays armed: losing durability is
			// worse than losing the timer, but losing BOTH because the
			// store hiccuped is worse still. Report so the caller can
			// decide, without silently unarming.
			return fmt.Errorf("timerwheel: persist %s/%s: %w", entityKey, op.ID, err)
		}
	}
	return nil
}

// Cancel removes a timer. Cancelling an absent timer is a no-op, which
// the fsm.Scheduler contract requires.
func (w *Wheel) Cancel(ctx context.Context, entityKey, timerID string) error {
	_ = w.shardFor(entityKey).remove(entityKey, timerID)
	if w.persistent(timerID) {
		if err := w.cfg.Store.DeleteRecord(ctx, w.cfg.Realm, w.storageForEntity(entityKey),
			recordID(entityKey, timerID)); err != nil {
			return fmt.Errorf("timerwheel: delete %s/%s: %w", entityKey, timerID, err)
		}
	}
	return nil
}

// Pending reports how many timers are armed. Diagnostics and tests.
func (w *Wheel) Pending() int {
	n := 0
	for _, s := range w.shards {
		n += s.len()
	}
	return n
}

// runShard sleeps until this shard's earliest deadline, fires whatever
// is due, and repeats.
func (w *Wheel) runShard(ctx context.Context, s *shard) {
	for {
		next, ok := s.earliest()
		var wait time.Duration
		switch {
		case !ok:
			// Nothing armed: block until woken by an Arm or by Stop.
			wait = time.Hour
		default:
			wait = time.Until(next)
			if wait < 0 {
				wait = 0
			}
		}

		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-s.wakeCh:
			t.Stop()
			continue // re-evaluate: something was armed or cancelled
		case <-t.C:
		}

		for _, e := range s.popDue(time.Now()) {
			// Hand to the dispatch goroutine. Blocking here means the
			// queue is full, i.e. expiry handling is genuinely behind —
			// counted, so /saturation says so rather than the wheel
			// quietly absorbing it.
			select {
			case s.fireCh <- e:
			default:
				s.blocked.Add(1)
				select {
				case s.fireCh <- e:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

// runPeriodicRecover re-runs recovery on an interval, picking up
// durable records this instance owns but has never seen — the ones
// armed elsewhere. Upsert makes it idempotent, so a record already in
// memory is simply refreshed.
func (w *Wheel) runPeriodicRecover(ctx context.Context) {
	t := time.NewTicker(w.cfg.RecoverInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := w.Recover(ctx); err != nil {
				w.log.Warn("timerwheel: periodic recovery", "err", err)
			} else if n > 0 {
				w.log.Info("timerwheel: periodic recovery", "timers", n)
			}
		}
	}
}

// runDispatch is the shard's handler goroutine: one per shard, so
// expiries stay ordered within a shard (and therefore within an
// entity) while the clock is never held by a handler.
func (w *Wheel) runDispatch(ctx context.Context, s *shard) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-s.fireCh:
			// Lateness is measured at DISPATCH, not at pop: the gap
			// between when a timer was due and when its handler actually
			// started is the number an operator cares about, and it is
			// the one a deep queue inflates.
			s.lateNs.Store(int64(time.Since(e.deadline)))
			w.fire(ctx, s.index, e)
		}
	}
}

func (w *Wheel) fire(ctx context.Context, shardIdx int, e *entry) {
	// ENTITLEMENT is checked at FIRE time, not at arm time. Membership
	// can change between the two, and a timer the new owner has already
	// recovered must not also fire here. Owning the shard grants it;
	// so does having armed it with no reassignment since, because then
	// nobody else can be holding it. See EpochOwner.
	if !w.mayFire(shardIdx, e) {
		w.notOwned.Add(1)
		w.shards[shardIdx].done(e.entityKey, e.id)
		return
	}
	if w.persistent(e.id) {
		// Delete BEFORE dispatch. The alternative — dispatch then
		// delete — re-fires the timer after a crash between the two,
		// and a duplicated NAS supervision expiry is a spurious
		// release. Losing one on a crash is the safer direction.
		if err := w.cfg.Store.DeleteRecord(ctx, w.cfg.Realm, w.storageFor(shardIdx),
			recordID(e.entityKey, e.id)); err != nil {
			w.log.Warn("timerwheel: delete fired timer",
				"entity", e.entityKey, "timer", e.id, "err", err)
		}
	}
	fireCtx, cancel := context.WithTimeout(ctx, w.cfg.FireTimeout)
	defer cancel()
	w.cfg.Fire(fireCtx, e.entityKey, e.ev)
	w.shards[shardIdx].done(e.entityKey, e.id)
}

// ---------------------------------------------------------------------
// durability
// ---------------------------------------------------------------------

// durableTimer is the persisted form. The absolute deadline is stored,
// not the remaining duration: a reload minutes later must fire at the
// original instant, and a duration would silently extend every timer by
// however long the outage lasted.
type durableTimer struct {
	EntityKey string    `json:"entityKey"`
	ID        string    `json:"id"`
	Deadline  time.Time `json:"deadline"`
	EventType int       `json:"eventType"`
}

func recordID(entityKey, timerID string) string { return entityKey + "|" + timerID }

func (w *Wheel) persist(ctx context.Context, entityKey, id string,
	deadline time.Time, ev fsm.Event) error {
	// Only Event.Type is persisted. Event.Data is caller-owned `any`
	// with no marshalling contract, and Event.Reply is a live channel —
	// neither survives a process boundary. The supervision timers this
	// substrate serves carry their identity in Type; anything richer
	// belongs in the entity's own record, which is right next to this
	// one on the same shard.
	blob, err := json.Marshal(durableTimer{
		EntityKey: entityKey, ID: id, Deadline: deadline, EventType: ev.Type,
	})
	if err != nil {
		return err
	}
	return w.cfg.Store.PutRecord(ctx, w.cfg.Realm, w.storageForEntity(entityKey),
		recordID(entityKey, id), blob)
}

// Recover reloads durable timers into the wheel — called at Start on a
// fresh instance, and again by a membership layer when this instance
// takes over shards.
//
// A deadline already in the past fires IMMEDIATELY rather than being
// discarded: a supervision timer that expired during an outage still
// has to expire, and dropping it strands whatever it was supervising.
//
// Only timers in shards this instance OWNS are loaded. The store holds
// the whole set's timers, so loading them all would put the estate's
// entire timer population in every replica's heap — at 500M that is not
// a subtlety, it is the difference between a bounded and an unbounded
// process. Under OwnAll (the default) this filter is a no-op, so the
// single-instance behaviour is unchanged.
func (w *Wheel) Recover(ctx context.Context) (int, error) {
	n, err := w.recoverDurable(ctx)
	if err != nil {
		return n, err
	}
	// DERIVED timers are rebuilt from the NF's own records rather than
	// read back from ours. Run this even when the wheel is not durable:
	// a derived timer never needed a store in the first place, so an
	// in-memory wheel can still recover its reachability supervision.
	if w.cfg.Rederive != nil {
		d, derr := w.cfg.Rederive(ctx, w.armDerived)
		if derr != nil {
			return n, fmt.Errorf("timerwheel: rederive: %w", derr)
		}
		if d > 0 {
			w.log.Info("timerwheel: rebuilt derived timers", "count", d)
		}
		n += d
	}
	return n, nil
}

// armDerived is the DerivedArmFunc handed to Rederive. It enforces
// ownership so the walking NF never has to know about shards, and it
// paces the past-due backlog exactly like the durable path — a
// takeover of a region's reachability timers is precisely the moment
// a burst would hurt most.
func (w *Wheel) armDerived(entityKey, timerID string, deadline time.Time, ev fsm.Event) bool {
	if entityKey == "" || timerID == "" {
		return false
	}
	idx := w.shardIndexFor(entityKey)
	if !w.cfg.Owner.Owns(idx) {
		return false
	}
	if w.cfg.RecoverRate > 0 && !deadline.After(time.Now()) {
		deadline = w.pacePastDue()
	}
	return w.shards[idx].upsertUnlessInFlight(&entry{
		entityKey: entityKey, id: timerID, deadline: deadline, ev: ev,
		epoch: w.epoch(),
	})
}

// pacePastDue hands out the next catch-up instant for an already-
// expired timer, spacing them at RecoverRate.
//
// The sequence is wheel-wide and monotonic rather than per-call:
// durable and derived recovery run back to back on a takeover, and
// two independently-numbered backlogs would collide slot for slot and
// produce exactly the burst the pacing exists to prevent.
func (w *Wheel) pacePastDue() time.Time {
	slot := w.paceSeq.Add(1) - 1
	spacing := time.Second / time.Duration(w.cfg.RecoverRate)
	return time.Now().Add(time.Duration(slot) * spacing)
}

// recoverDurable reloads the durable records this instance owns.
//
// The normal path lists ONLY the owned shards' storages, so a takeover
// is proportional to what it takes over. The migration path — no layout
// marker (the flat legacy layout) or a changed shard count — scans the
// old storages and adopts records into their new homes; see storage.go
// for why that has to be an estate-wide scan exactly once.
func (w *Wheel) recoverDurable(ctx context.Context) (int, error) {
	if !w.durable() {
		return 0, nil
	}
	oldShards, hasLayout := w.readLayout(ctx)

	var sources []string
	migrate := false
	switch {
	case !hasLayout:
		// Either a fresh install (the legacy storage is empty and this
		// costs one empty listing) or an upgrade from the flat layout
		// (it holds everything and this drains it).
		sources = []string{w.cfg.Storage}
		migrate = true
		w.log.Info("timerwheel: no storage layout marker — adopting from the flat layout",
			"storage", w.cfg.Storage)
	case oldShards != len(w.shards):
		sources = make([]string, 0, oldShards)
		for i := 0; i < oldShards; i++ {
			sources = append(sources, w.storageFor(i))
		}
		migrate = true
		w.log.Warn("timerwheel: shard count changed — migrating durable timers",
			"from", oldShards, "to", len(w.shards))
	default:
		for i := range w.shards {
			if w.cfg.Owner.Owns(i) {
				sources = append(sources, w.storageFor(i))
			}
		}
	}

	n, paced := 0, 0
	for _, src := range sources {
		armed, p, err := w.recoverFrom(ctx, src, migrate)
		if err != nil {
			return n, err
		}
		n += armed
		paced += p
	}
	// Record the layout on EVERY recovery, not only after a migration.
	// The migration logic reads "no marker" as "the flat legacy
	// layout", so the invariant it depends on is that any wheel which
	// has started has a marker. Writing it once per start — one small
	// idempotent put — is what makes that true even if an earlier
	// write failed.
	w.writeLayout(ctx)
	if n > 0 {
		w.log.Info("timerwheel: recovered durable timers",
			"count", n, "pastDuePaced", paced, "rate", w.cfg.RecoverRate,
			"storages", len(sources), "migrated", migrate)
	}
	return n, nil
}

// ---------------------------------------------------------------------
// shard
// ---------------------------------------------------------------------

type entry struct {
	entityKey string
	id        string
	deadline  time.Time
	ev        fsm.Event

	// epoch is the membership epoch when this timer entered memory.
	// Equal to the current epoch means no reassignment has happened
	// since, so this instance is the only one holding it. See
	// EpochOwner.
	epoch uint64
	index int // heap position, maintained by heap.Interface
}

type shard struct {
	index int
	mu    sync.Mutex
	h     entryHeap
	byKey map[string]*entry // recordID -> entry, for upsert/remove

	// inFlight holds record IDs popped from the heap but not yet
	// dispatched.
	//
	// Between the pop and the handler running, the timer is in NEITHER
	// the heap nor deleted from the store — the durable delete happens
	// at dispatch, deliberately off the clock goroutine. A recovery
	// landing in that window would read the record, see nothing in the
	// heap, re-arm it, and fire the same expiry twice. Rare per timer
	// and not rare at all across millions of them once RecoverInterval
	// is on.
	inFlight map[string]struct{}
	wakeCh   chan struct{}

	// fireCh hands due timers to the shard's DISPATCH goroutine.
	//
	// The clock goroutine must never run a handler itself. OnFire does
	// real I/O — the SMF's expiry path re-sends N1 and touches the
	// UDSF — and it is bounded only by FireTimeout, so a handler that
	// stalls used to hold the shard's clock for up to 15 seconds and
	// make every OTHER timer on the shard that late. With ~5M timers
	// per shard at 500M that is not a corner case, it is the normal
	// consequence of one slow peer.
	//
	// A single dispatch goroutine per shard keeps the ordering the
	// package documents — one entity's timers are handled in arm
	// order, since an entity maps to exactly one shard — while the
	// clock stays free to keep time.
	//
	// The residual limit, stated plainly: dispatch is still SERIAL
	// within a shard, so a stalled handler does delay later handlers on
	// the same shard, bounded by FireTimeout. Ordering is why, and a
	// worker pool would not really help — handlers stall because a peer
	// NF is slow, which stalls many of them at once, not one. What the
	// split fixes is that the wheel's TIMEKEEPING no longer degrades
	// with the handler, and the delay is measured instead of invisible.
	fireCh chan *entry

	// lateNs is the most recent dispatch lateness in nanoseconds, and
	// blocked counts how many times the clock had to wait for the
	// dispatch queue. Both are read by the saturation source: a full
	// queue is the honest signal that expiry handling, not the wheel,
	// is the thing that cannot keep up.
	lateNs  atomic.Int64
	blocked atomic.Int64
}

func newShard(i, queue int) *shard {
	return &shard{
		index:    i,
		byKey:    map[string]*entry{},
		inFlight: map[string]struct{}{},
		wakeCh:   make(chan struct{}, 1),
		fireCh:   make(chan *entry, queue),
	}
}

// wake nudges the shard goroutine without blocking. The buffered
// channel plus the default case makes this safe to call from any
// number of Arm callers concurrently.
func (s *shard) wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// upsert adds or replaces a timer, waking the clock ONLY when the
// shard's earliest deadline actually moved.
//
// Waking unconditionally costs a goroutine wakeup and a full
// re-evaluation per arm. At 500M the arm rate is driven by Service
// Request — millions per second — and almost every one of those arms
// is for a deadline far in the future, behind a head that has not
// moved. The clock has nothing to recompute, so the wakeup is pure
// burn: the shard goroutine spins at the arm rate instead of the
// expiry rate.
func (s *shard) upsert(e *entry) {
	k := recordID(e.entityKey, e.id)
	s.mu.Lock()
	if old, ok := s.byKey[k]; ok {
		heap.Remove(&s.h, old.index)
	}
	heap.Push(&s.h, e)
	s.byKey[k] = e
	// e.index is maintained by heap.Interface; 0 means it is the
	// earliest deadline and the clock's current sleep is now wrong.
	isHead := e.index == 0
	s.mu.Unlock()
	if isHead {
		s.wake()
	}
}

// remove drops a timer and reports whether it was there. Same
// head-only wake rule as upsert — and cancelling a timer that is not
// the head, or not armed at all, must not wake the clock: defensive
// cancels are emitted on ordinary uplink traffic and are the highest
// rate operation the wheel sees.
func (s *shard) remove(entityKey, timerID string) bool {
	k := recordID(entityKey, timerID)
	s.mu.Lock()
	e, ok := s.byKey[k]
	wasHead := false
	if ok {
		wasHead = e.index == 0
		heap.Remove(&s.h, e.index)
		delete(s.byKey, k)
	}
	s.mu.Unlock()
	if wasHead {
		s.wake()
	}
	return ok
}

func (s *shard) earliest() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.h.Len() == 0 {
		return time.Time{}, false
	}
	return s.h[0].deadline, true
}

func (s *shard) popDue(now time.Time) []*entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*entry
	for s.h.Len() > 0 && !s.h[0].deadline.After(now) {
		e := heap.Pop(&s.h).(*entry)
		k := recordID(e.entityKey, e.id)
		delete(s.byKey, k)
		// Claimed for dispatch: a concurrent recovery must not re-arm
		// it from the record that is about to be deleted.
		s.inFlight[k] = struct{}{}
		out = append(out, e)
	}
	return out
}

// done releases a dispatched entry's in-flight claim.
func (s *shard) done(entityKey, timerID string) {
	k := recordID(entityKey, timerID)
	s.mu.Lock()
	delete(s.inFlight, k)
	s.mu.Unlock()
}

// upsertUnlessInFlight is the recovery-side arm. It refuses an entry
// currently being dispatched, which is what stops a recovery
// resurrecting a timer that is already on its way to its handler.
func (s *shard) upsertUnlessInFlight(e *entry) bool {
	k := recordID(e.entityKey, e.id)
	s.mu.Lock()
	_, busy := s.inFlight[k]
	s.mu.Unlock()
	if busy {
		return false
	}
	s.upsert(e)
	return true
}

func (s *shard) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.h.Len()
}

type entryHeap []*entry

func (h entryHeap) Len() int           { return len(h) }
func (h entryHeap) Less(i, j int) bool { return h[i].deadline.Before(h[j].deadline) }
func (h entryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *entryHeap) Push(x any)        { e := x.(*entry); e.index = len(*h); *h = append(*h, e) }
func (h *entryHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return e
}
