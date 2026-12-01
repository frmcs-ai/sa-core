// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// Why Cancel still issues a store DELETE on an in-memory miss.
//
// The audit (§4.6) proposed eliding it: if the heap did not have the
// timer, why ask the store to delete it? These tests are the answer,
// kept as tests rather than a comment so the idea cannot come back
// without failing something.

// THE COUNTEREXAMPLE. Eliding requires "not in my memory" to imply "not
// in the store". It does not, in the DEFAULT posture: pods share one
// storage, so a peer's record is invisible to this pod's heap. Eliding
// would leave it to fire later — a spurious supervision expiry for a
// procedure that was cancelled.
func TestCancelMissMayStillHaveADurableRecord(t *testing.T) {
	st := newMemStore()
	ctx := context.Background()

	// Pod A starts and recovers an empty store.
	a, _ := startWheel(t, Config{Shards: 4, Store: st, Realm: "5gc", Storage: "timers"})
	// Pod B arms afterwards. The record exists; A's heap has never
	// seen it and never will until A recovers again.
	b, _ := startWheel(t, Config{Shards: 4, Store: st, Realm: "5gc", Storage: "timers"})
	if err := b.Arm(ctx, "ue-1", fsm.TimerOp{ID: "T3560", After: time.Hour}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	if st.len() != 1 {
		t.Fatalf("store has %d records, want B's one", st.len())
	}

	// A now handles ue-1 and cancels. Its heap misses...
	if a.shardFor("ue-1").remove("ue-1", "T3560") {
		t.Fatal("pod A had the timer in memory — the counterexample no longer holds")
	}
	// ...and the real Cancel must still clear the durable record.
	if err := a.Cancel(ctx, "ue-1", "T3560"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if st.len() != 0 {
		t.Fatalf("Cancel left %d durable records behind — a cancelled timer "+
			"will be recovered and fired", st.len())
	}
}

// The traffic the elision was meant to remove is already gone, by two
// other routes — which is why the unsound optimisation is not needed.
//
// Route one: derived timers never touch the store at all, and the AMF's
// reachability pair (the highest-rate cancels in the core, emitted on
// every uplink from a CM-IDLE UE) are derived.
func TestDerivedCancelsCostNoStoreOperations(t *testing.T) {
	st := &countingStore{memStore: newMemStore()}
	w, _ := startWheel(t, Config{
		Store: st, Realm: "5gc", Storage: "timers",
		IsDerived: derivedIs("MOBILE-REACHABLE", "IMPLICIT-DEREG"),
	})
	ctx := context.Background()
	for i := 0; i < 100; i++ {
		key := fmt.Sprintf("ue-%d", i)
		_ = w.Cancel(ctx, key, "MOBILE-REACHABLE")
		_ = w.Cancel(ctx, key, "IMPLICIT-DEREG")
	}
	if n := st.deletes(); n != 0 {
		t.Fatalf("200 reachability cancels issued %d store deletes, want 0", n)
	}
}

// Route two: the AMF only emits the cancels its flags say are armed
// (nf/amf/internal/gmm/timers.go), so a durable cancel that reaches the
// store is one that had something to delete. This is the wheel-side
// half — a cancel for a timer this wheel really did arm costs exactly
// one delete, not more.
func TestArmedCancelCostsExactlyOneDelete(t *testing.T) {
	st := &countingStore{memStore: newMemStore()}
	w, _ := startWheel(t, Config{Store: st, Realm: "5gc", Storage: "timers"})
	ctx := context.Background()
	_ = w.Arm(ctx, "ue-1", fsm.TimerOp{ID: "T3513", After: time.Hour})
	_ = w.Cancel(ctx, "ue-1", "T3513")
	if n := st.deletes(); n != 1 {
		t.Fatalf("one armed cancel issued %d deletes, want 1", n)
	}
	if st.len() != 0 {
		t.Fatalf("store still holds %d records", st.len())
	}
}

// A timer armed on an instance that does NOT own its shard is not fired
// there — correctly, or a reassignment would double-fire — but that
// leaves its durable record waiting for the owner's next recovery.
// Under membership that only happens on a membership change, so the
// drop is counted and surfaced rather than being silent.
func TestNonOwnerArmIsCountedNotSilentlyLost(t *testing.T) {
	st := newMemStore()
	w, f := startWheel(t, Config{
		Shards: 4, Store: st, Realm: "5gc", Storage: "timers",
		Owner: ownOnly(0),
	})
	key := ""
	for i := 0; i < 500; i++ {
		k := fmt.Sprintf("ue-%d", i)
		if w.shardIndexFor(k) != 0 {
			key = k
			break
		}
	}
	if key == "" {
		t.Fatal("no key off shard 0")
	}
	if err := w.Arm(context.Background(), key,
		fsm.TimerOp{ID: "T3560", After: 10 * time.Millisecond}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool { return w.Stats().NotOwned > 0 })

	if len(f.all()) != 0 {
		t.Fatal("an unowned shard's timer fired here")
	}
	// The record survives for its owner — losing it would be worse.
	if st.len() != 1 {
		t.Fatalf("store holds %d records, want the 1 waiting for its owner", st.len())
	}
}

// The periodic pass is what bounds how long such a record waits. It is
// affordable only because recovery became O(owned) with shard-scoped
// storage.
func TestPeriodicRecoveryPicksUpRecordsArmedElsewhere(t *testing.T) {
	st := newMemStore()
	ctx := context.Background()

	// A record armed by somebody else, in shard 0's storage, that this
	// instance will only learn about by re-scanning.
	seed, _ := New(Config{
		Fire: func(context.Context, string, fsm.Event) {}, Shards: 4,
		Store: st, Realm: "5gc", Storage: "timers",
	})
	key := ""
	for i := 0; i < 500; i++ {
		k := fmt.Sprintf("ue-%d", i)
		if seed.shardIndexFor(k) == 0 {
			key = k
			break
		}
	}
	if key == "" {
		t.Fatal("no key on shard 0")
	}
	if err := seed.Arm(ctx, key, fsm.TimerOp{ID: "T3560", After: 20 * time.Millisecond}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	seed.writeLayout(ctx)

	// This instance owns shard 0 and re-scans often.
	_, f := startWheel(t, Config{
		Shards: 4, Store: st, Realm: "5gc", Storage: "timers",
		Owner: ownOnly(0), RecoverInterval: 20 * time.Millisecond,
	})
	waitFor(t, 3*time.Second, func() bool { return len(f.all()) >= 1 })
}

// A recovery landing while a timer is between "popped by the clock"
// and "its durable record deleted" must not re-arm it. That window is
// what made TestRecover_AlreadyExpiredFiresImmediately flaky, and it is
// a production hazard once RecoverInterval is on: rare per timer,
// certain across millions.
//
// Tested at the shard primitive so it is deterministic — the window
// itself is microseconds wide and cannot be hit reliably from outside.
func TestPoppedTimerCannotBeReArmedByRecovery(t *testing.T) {
	s := newShard(0, 8)
	e := &entry{entityKey: "ue-1", id: "T3560", deadline: time.Now().Add(-time.Second)}
	s.upsert(e)

	due := s.popDue(time.Now())
	if len(due) != 1 {
		t.Fatalf("popDue returned %d entries, want 1", len(due))
	}
	// The entry is now in flight: not in the heap, record not yet gone.
	if ok := s.upsertUnlessInFlight(&entry{
		entityKey: "ue-1", id: "T3560", deadline: time.Now().Add(time.Hour),
	}); ok {
		t.Fatal("recovery re-armed a timer that is being dispatched — it would fire twice")
	}
	if s.len() != 0 {
		t.Fatalf("shard holds %d entries after a refused re-arm", s.len())
	}

	// Once dispatched, the claim is released and a later recovery may
	// legitimately re-arm the same (entity, id) — a NEW timer.
	s.done("ue-1", "T3560")
	if ok := s.upsertUnlessInFlight(&entry{
		entityKey: "ue-1", id: "T3560", deadline: time.Now().Add(time.Hour),
	}); !ok {
		t.Fatal("a re-arm after dispatch was refused — the claim was never released")
	}
	if s.len() != 1 {
		t.Fatalf("shard holds %d entries, want the re-armed 1", s.len())
	}
}

// End to end, with a store whose delete blocks: the record is still
// readable while the timer is in flight, so a recovery in that window
// sees it — and must still not re-arm it.
func TestRecoveryDuringASlowDeleteDoesNotDoubleFire(t *testing.T) {
	base := newMemStore()
	st := &blockingDeleteStore{memStore: base, gate: make(chan struct{})}
	fires := make(chan string, 8)

	w, err := New(Config{
		Shards: 2, Store: st, Realm: "5gc", Storage: "timers",
		Fire: func(_ context.Context, key string, _ fsm.Event) { fires <- key },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = w.Stop(context.Background()) }()

	ctx := context.Background()
	if err := w.Arm(ctx, "ue-1", fsm.TimerOp{ID: "T3560", After: 10 * time.Millisecond}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	// Wait until the dispatcher is stuck inside the delete. The record
	// is still there, and the entry is out of the heap.
	waitFor(t, 2*time.Second, func() bool { return st.blockedNow() })
	if base.len() == 0 {
		t.Fatal("the record was gone before the delete completed")
	}

	if _, err := w.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if got := w.Pending(); got != 0 {
		t.Fatalf("recovery re-armed %d in-flight timers", got)
	}

	close(st.gate)
	select {
	case <-fires:
	case <-time.After(2 * time.Second):
		t.Fatal("the timer never fired")
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case k := <-fires:
		t.Fatalf("the same expiry fired a second time (%s)", k)
	default:
	}
}

type blockingDeleteStore struct {
	*memStore
	gate    chan struct{}
	blocked atomic.Bool
}

func (b *blockingDeleteStore) DeleteRecord(ctx context.Context, realm, storage, id string) error {
	b.blocked.Store(true)
	<-b.gate
	b.blocked.Store(false)
	return b.memStore.DeleteRecord(ctx, realm, storage, id)
}

func (b *blockingDeleteStore) blockedNow() bool { return b.blocked.Load() }

// epochOwner is an Owner that reports a membership epoch, so the wheel
// can tell "I armed this and nothing has been reassigned since" from
// "the map moved and a peer may hold it".
type epochOwner struct {
	own   func(int) bool
	epoch atomic.Uint64
}

func (e *epochOwner) Owns(shard int) bool { return e.own(shard) }
func (e *epochOwner) Epoch() uint64       { return e.epoch.Load() }

// THE FIX for arms that land away from the owner. With a plain Owner
// those expiries are dropped and wait for the owner's next recovery —
// for a 6-second NAS supervision timer, indistinguishable from never.
// With an epoch, the armer fires its own timer as long as nothing has
// been reassigned since.
func TestOffOwnerArmFiresWhileTheEpochHolds(t *testing.T) {
	owner := &epochOwner{own: func(shard int) bool { return shard == 0 }}
	owner.epoch.Store(7)

	st := newMemStore()
	w, f := startWheel(t, Config{
		Shards: 4, Store: st, Realm: "5gc", Storage: "timers", Owner: owner,
	})
	key := ""
	for i := 0; i < 500; i++ {
		k := fmt.Sprintf("ue-%d", i)
		if w.shardIndexFor(k) != 0 {
			key = k
			break
		}
	}
	if key == "" {
		t.Fatal("no key off shard 0")
	}
	if err := w.Arm(context.Background(), key,
		fsm.TimerOp{ID: "T3560", After: 10 * time.Millisecond}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool { return len(f.all()) == 1 })
	if n := w.Stats().NotOwned; n != 0 {
		t.Fatalf("NotOwned = %d — the timer was dropped rather than fired", n)
	}
	// And its durable record was cleaned up, like any fired timer.
	waitFor(t, time.Second, func() bool { return st.len() == 0 })
}

// Once the map moves, the new owner may have recovered the same record,
// so the armer must stop. This is the whole reason the check exists.
func TestOffOwnerArmStopsFiringAfterAReassignment(t *testing.T) {
	owner := &epochOwner{own: func(shard int) bool { return shard == 0 }}
	owner.epoch.Store(7)

	st := newMemStore()
	w, f := startWheel(t, Config{
		Shards: 4, Store: st, Realm: "5gc", Storage: "timers", Owner: owner,
	})
	key := ""
	for i := 0; i < 500; i++ {
		k := fmt.Sprintf("ue-%d", i)
		if w.shardIndexFor(k) != 0 {
			key = k
			break
		}
	}
	if err := w.Arm(context.Background(), key,
		fsm.TimerOp{ID: "T3560", After: 80 * time.Millisecond}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	// Membership changes before the deadline.
	owner.epoch.Add(1)

	waitFor(t, 2*time.Second, func() bool { return w.Stats().NotOwned > 0 })
	if len(f.all()) != 0 {
		t.Fatal("fired after a reassignment — the new owner may have recovered it too")
	}
	// The record survives for whoever owns the shard now.
	if st.len() != 1 {
		t.Fatalf("store holds %d records, want the 1 left for the new owner", st.len())
	}
}

// Owning the shard is still sufficient on its own, whatever the epoch.
func TestOwnedShardFiresRegardlessOfEpoch(t *testing.T) {
	owner := &epochOwner{own: func(shard int) bool { return shard == 0 }}
	st := newMemStore()
	w, f := startWheel(t, Config{
		Shards: 4, Store: st, Realm: "5gc", Storage: "timers", Owner: owner,
	})
	key := ""
	for i := 0; i < 500; i++ {
		k := fmt.Sprintf("ue-%d", i)
		if w.shardIndexFor(k) == 0 {
			key = k
			break
		}
	}
	if err := w.Arm(context.Background(), key,
		fsm.TimerOp{ID: "T3560", After: 20 * time.Millisecond}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	owner.epoch.Add(5) // reassignments elsewhere must not matter
	waitFor(t, 2*time.Second, func() bool { return len(f.all()) == 1 })
}

// An Owner with no epoch keeps the conservative rule, so OwnAll and any
// fixed assignment behave exactly as before.
func TestOwnerWithoutAnEpochKeepsTheConservativeRule(t *testing.T) {
	st := newMemStore()
	w, f := startWheel(t, Config{
		Shards: 4, Store: st, Realm: "5gc", Storage: "timers",
		Owner: ownOnly(0), // no Epoch method
	})
	key := ""
	for i := 0; i < 500; i++ {
		k := fmt.Sprintf("ue-%d", i)
		if w.shardIndexFor(k) != 0 {
			key = k
			break
		}
	}
	if err := w.Arm(context.Background(), key,
		fsm.TimerOp{ID: "T3560", After: 10 * time.Millisecond}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool { return w.Stats().NotOwned > 0 })
	if len(f.all()) != 0 {
		t.Fatal("a non-epoch Owner fired an unowned shard's timer — behaviour changed")
	}
}

// A recovered record is stamped with the CURRENT epoch, so a later
// reassignment stops it firing here — it must not inherit the epoch of
// whoever armed it originally.
func TestRecoveredTimersTakeTheCurrentEpoch(t *testing.T) {
	owner := &epochOwner{own: func(int) bool { return true }}
	owner.epoch.Store(3)

	st := newMemStore()
	armInto(t, st, Config{Shards: 4}, []string{"ue-1"})

	w, _ := startWheel(t, Config{
		Shards: 4, Store: st, Realm: "5gc", Storage: "timers", Owner: owner,
	})
	if w.Pending() != 1 {
		t.Fatalf("recovered %d timers, want 1", w.Pending())
	}
	for _, s := range w.shards {
		for _, e := range s.byKey {
			if e.epoch != 3 {
				t.Fatalf("recovered entry carries epoch %d, want the current 3", e.epoch)
			}
		}
	}
}
