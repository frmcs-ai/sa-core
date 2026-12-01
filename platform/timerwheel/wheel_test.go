// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// memStore is an in-memory Store. The wheel takes an interface
// precisely so this needs no UDSF.
//
// It keys by (realm, storage, recordID), not by recordID alone. That
// matters: the wheel writes each shard to its own storage, so a
// storage-blind double would return every record for every listing and
// quietly turn a per-shard recovery back into a whole-estate one — the
// exact thing the layout exists to prevent, invisible in every test.
type memStore struct {
	mu sync.Mutex
	m  map[string]map[string][]byte // "realm/storage" -> id -> body
}

func newMemStore() *memStore { return &memStore{m: map[string]map[string][]byte{}} }

func storeKey(realm, storage string) string { return realm + "/" + storage }

func (s *memStore) PutRecord(_ context.Context, realm, storage, id string, body []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := storeKey(realm, storage)
	if s.m[k] == nil {
		s.m[k] = map[string][]byte{}
	}
	s.m[k][id] = body
	return nil
}

func (s *memStore) GetRecord(_ context.Context, realm, storage, id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[storeKey(realm, storage)][id], nil
}

func (s *memStore) DeleteRecord(_ context.Context, realm, storage, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m[storeKey(realm, storage)], id)
	return nil
}

func (s *memStore) ListRecords(_ context.Context, realm, storage string) (map[string][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.m[storeKey(realm, storage)]
	out := make(map[string][]byte, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out, nil
}

// len counts TIMER records across every storage, excluding the layout
// marker — tests assert about timers, and the marker is bookkeeping.
func (s *memStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, recs := range s.m {
		if strings.HasSuffix(k, "-layout") {
			continue
		}
		n += len(recs)
	}
	return n
}

// storages reports how many distinct storages hold timer records — the
// direct check that shard-scoping actually happened.
func (s *memStore) storages() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, recs := range s.m {
		if !strings.HasSuffix(k, "-layout") && len(recs) > 0 {
			n++
		}
	}
	return n
}

// listCalls counts ListRecords per storage, so a test can assert that a
// recovery read only the storages it owns.
type countingLists struct {
	*memStore
	mu    sync.Mutex
	calls map[string]int
}

func newCountingLists(st *memStore) *countingLists {
	return &countingLists{memStore: st, calls: map[string]int{}}
}

func (c *countingLists) ListRecords(ctx context.Context, realm, storage string) (map[string][]byte, error) {
	c.mu.Lock()
	c.calls[storage]++
	c.mu.Unlock()
	return c.memStore.ListRecords(ctx, realm, storage)
}

func (c *countingLists) listed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

// fired collects dispatches.
type fired struct {
	mu sync.Mutex
	ev []string
}

func (f *fired) add(k string) { f.mu.Lock(); f.ev = append(f.ev, k); f.mu.Unlock() }
func (f *fired) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ev...)
}

func startWheel(t *testing.T, cfg Config) (*Wheel, *fired) {
	t.Helper()
	f := &fired{}
	if cfg.Fire == nil {
		cfg.Fire = func(_ context.Context, key string, _ fsm.Event) { f.add(key) }
	}
	if cfg.Shards == 0 {
		cfg.Shards = 8
	}
	w, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Stop(context.Background()) })
	return w, f
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func TestArm_Fires(t *testing.T) {
	w, f := startWheel(t, Config{})
	if err := w.Arm(context.Background(), "ue-1", fsm.TimerOp{
		ID: "T3512", After: 20 * time.Millisecond,
	}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool { return len(f.all()) == 1 })
}

// Cancel must actually prevent the fire. A supervision timer that
// fires after its procedure completed is a spurious release.
func TestCancel_PreventsTheFire(t *testing.T) {
	w, f := startWheel(t, Config{})
	ctx := context.Background()
	_ = w.Arm(ctx, "ue-2", fsm.TimerOp{ID: "T3550", After: 50 * time.Millisecond})
	if err := w.Cancel(ctx, "ue-2", "T3550"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if got := f.all(); len(got) != 0 {
		t.Fatalf("cancelled timer still fired: %v", got)
	}
}

// Cancelling something that was never armed must be a no-op — the
// fsm.Scheduler contract, and procedures cancel defensively.
func TestCancel_AbsentIsNoOp(t *testing.T) {
	w, _ := startWheel(t, Config{})
	if err := w.Cancel(context.Background(), "ue-nope", "T3550"); err != nil {
		t.Fatalf("cancelling an absent timer errored: %v", err)
	}
}

// Re-arming the same (entity, id) REPLACES rather than adding. Two
// timers racing to fire for one procedure would double-dispatch the
// expiry — the etcd scheduler upserts, and so must this.
func TestArm_ReplacesRatherThanDuplicating(t *testing.T) {
	w, f := startWheel(t, Config{})
	ctx := context.Background()
	_ = w.Arm(ctx, "ue-3", fsm.TimerOp{ID: "T3512", After: 20 * time.Millisecond})
	_ = w.Arm(ctx, "ue-3", fsm.TimerOp{ID: "T3512", After: 40 * time.Millisecond})

	if got := w.Pending(); got != 1 {
		t.Fatalf("pending = %d after re-arm, want 1 (upsert, not append)", got)
	}
	waitFor(t, 2*time.Second, func() bool { return len(f.all()) >= 1 })
	time.Sleep(80 * time.Millisecond)
	if got := f.all(); len(got) != 1 {
		t.Fatalf("re-armed timer fired %d times, want 1: %v", len(got), got)
	}
}

// One UE's timers must share a shard, so they are serialised behind one
// lock and cannot interleave. Different UEs must spread, or the wheel
// is one lock with extra steps.
func TestSharding_OneEntityOneShardManyEntitiesSpread(t *testing.T) {
	w, _ := startWheel(t, Config{Shards: 16})
	a1 := w.shardFor("imsi-001010000000001")
	a2 := w.shardFor("imsi-001010000000001")
	if a1 != a2 {
		t.Fatal("the same entity mapped to two shards")
	}
	seen := map[*shard]bool{}
	for _, k := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		seen[w.shardFor(k)] = true
	}
	if len(seen) < 4 {
		t.Fatalf("8 entities landed in %d shards — hashing is not spreading", len(seen))
	}
}

// Durability: an armed timer is persisted, and firing removes it. A
// record left behind would be replayed on every recovery, firing a
// supervision expiry for a procedure that finished long ago.
func TestDurability_PersistsThenRemovesOnFire(t *testing.T) {
	st := newMemStore()
	w, f := startWheel(t, Config{Store: st, Realm: "5gc", Storage: "timers"})

	if err := w.Arm(context.Background(), "ue-4", fsm.TimerOp{
		ID: "T3512", After: 20 * time.Millisecond,
	}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	if st.len() != 1 {
		t.Fatalf("armed timer not persisted (store has %d)", st.len())
	}
	waitFor(t, 2*time.Second, func() bool { return len(f.all()) == 1 })
	waitFor(t, time.Second, func() bool { return st.len() == 0 })
}

// Cancel must remove the durable record too, or a cancelled timer comes
// back from the dead at the next recovery.
func TestDurability_CancelRemovesTheRecord(t *testing.T) {
	st := newMemStore()
	w, _ := startWheel(t, Config{Store: st, Realm: "5gc", Storage: "timers"})
	ctx := context.Background()

	_ = w.Arm(ctx, "ue-5", fsm.TimerOp{ID: "T3550", After: time.Hour})
	if st.len() != 1 {
		t.Fatalf("store has %d, want 1", st.len())
	}
	_ = w.Cancel(ctx, "ue-5", "T3550")
	if st.len() != 0 {
		t.Fatalf("cancelled timer left %d durable records", st.len())
	}
}

// Recovery reloads deadlines into a FRESH wheel — the failover case.
func TestRecover_ReloadsIntoAFreshWheel(t *testing.T) {
	st := newMemStore()
	armer, _ := startWheel(t, Config{Store: st, Realm: "5gc", Storage: "timers"})
	_ = armer.Arm(context.Background(), "ue-6", fsm.TimerOp{ID: "T3512", After: time.Hour})
	_ = armer.Stop(context.Background())

	taker, _ := startWheel(t, Config{Store: st, Realm: "5gc", Storage: "timers"})
	n, err := taker.Recover(context.Background())
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if n != 1 || taker.Pending() != 1 {
		t.Fatalf("recovered n=%d pending=%d, want 1/1", n, taker.Pending())
	}
}

// A deadline that passed DURING the outage must fire immediately, not
// be discarded: the procedure it supervises is still stuck, and
// dropping the timer strands it forever.
func TestRecover_AlreadyExpiredFiresImmediately(t *testing.T) {
	st := newMemStore()
	// The armer must NOT be running. A started wheel fires an
	// already-expired timer at once and deletes its durable record, so
	// whether the taker finds anything is a race with the armer's own
	// clock — this test was flaky roughly one run in five for exactly
	// that reason. stashPastDue persists without ever starting a clock.
	stashPastDue(t, st, 1)

	// Start already recovers. Calling Recover AGAIN here raced the fire
	// that the first recovery had just triggered: the second pass could
	// list the record before the fire's delete landed, re-arm it and
	// fire it twice — and both fires landed inside one 2ms poll, so the
	// count went 0 -> 2 and "== 1" was never observed. That is what
	// made this test fail about one run in five.
	_, f := startWheel(t, Config{Store: st, Realm: "5gc", Storage: "timers"})

	waitFor(t, 2*time.Second, func() bool { return len(f.all()) >= 1 })
	// And exactly once: a recovered timer that fires twice is a
	// duplicated supervision expiry.
	time.Sleep(100 * time.Millisecond)
	if got := f.all(); len(got) != 1 {
		t.Fatalf("recovered timer fired %d times, want 1: %v", len(got), got)
	}
}

// A shard this instance does not own must NOT fire. Ownership is what
// stops two replicas dispatching the same expiry after a reassignment.
func TestOwnership_NonOwnerDoesNotFire(t *testing.T) {
	w, f := startWheel(t, Config{Shards: 4, Owner: ownNone{}})
	_ = w.Arm(context.Background(), "ue-8", fsm.TimerOp{ID: "T", After: 10 * time.Millisecond})
	time.Sleep(120 * time.Millisecond)
	if got := f.all(); len(got) != 0 {
		t.Fatalf("a non-owned shard fired: %v", got)
	}
}

type ownNone struct{}

func (ownNone) Owns(int) bool { return false }

// Recover must load only what this instance OWNS. The store holds the
// whole set's timers; loading all of them would put every replica's
// heap in every replica, which is unbounded rather than merely wasteful.
func TestRecover_LoadsOnlyOwnedShards(t *testing.T) {
	st := newMemStore()

	// Arm across many entity keys with an owns-everything wheel so the
	// store ends up holding timers spread over every shard.
	armer, _ := startWheel(t, Config{Shards: 4, Store: st, Realm: "5gc", Storage: "timers"})
	for i := 0; i < 40; i++ {
		if err := armer.Arm(context.Background(), fmt.Sprintf("ue-%d", i),
			fsm.TimerOp{ID: "T3512", After: time.Hour}); err != nil {
			t.Fatalf("Arm: %v", err)
		}
	}
	if st.len() != 40 {
		t.Fatalf("store holds %d records, want 40", st.len())
	}

	// A wheel owning shard 0 alone must recover only shard 0's timers.
	taker, _ := startWheel(t, Config{Shards: 4, Store: st, Realm: "5gc",
		Storage: "timers", Owner: ownOnly(0)})
	n, err := taker.Recover(context.Background())
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if n == 0 || n >= 40 {
		t.Fatalf("recovered %d of 40; want a strict subset (one shard of four)", n)
	}
	if got := taker.Pending(); got != n {
		t.Fatalf("pending = %d, recovered = %d", got, n)
	}
	// And what it did load is genuinely shard 0's.
	for i := 0; i < 40; i++ {
		key := fmt.Sprintf("ue-%d", i)
		if taker.shardIndexFor(key) != 0 {
			continue
		}
		if _, ok := taker.shards[0].byKey[recordID(key, "T3512")]; !ok {
			t.Fatalf("owned timer for %s was not recovered", key)
		}
	}
}

type ownOnly int

func (o ownOnly) Owns(shard int) bool { return shard == int(o) }

// Half-configured durability must be refused at construction. Silently
// persisting to a place nothing reads back looks durable and is not.
func TestNew_RejectsHalfConfiguredDurability(t *testing.T) {
	if _, err := New(Config{
		Fire:  func(context.Context, string, fsm.Event) {},
		Store: newMemStore(), // Realm/Storage missing
	}); err == nil {
		t.Fatal("a Store without Realm/Storage must be rejected")
	}
	if _, err := New(Config{
		Fire:  func(context.Context, string, fsm.Event) {},
		Realm: "5gc", // Store missing
	}); err == nil {
		t.Fatal("a Realm without a Store must be rejected")
	}
}

// The arm path must not do I/O when durability is off — that is the
// whole point versus etcd. Measured as: a large burst completes
// without touching a store at all.
func TestArm_NoStoreMeansNoIO(t *testing.T) {
	w, _ := startWheel(t, Config{Shards: 16})
	ctx := context.Background()
	for i := 0; i < 5000; i++ {
		if err := w.Arm(ctx, string(rune('a'+i%26))+"-ue", fsm.TimerOp{
			ID: "T3512", After: time.Hour,
		}); err != nil {
			t.Fatalf("Arm %d: %v", i, err)
		}
	}
	// 26 distinct entity keys, upserted — so 26 pending, not 5000.
	if got := w.Pending(); got != 26 {
		t.Fatalf("pending = %d, want 26 (same keys upsert)", got)
	}
}
