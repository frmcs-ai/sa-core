// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// armInto persists timers without ever starting a clock, then records
// the layout — the state a running wheel leaves behind.
func armInto(t *testing.T, st Store, cfg Config, keys []string) *Wheel {
	t.Helper()
	cfg.Fire = func(context.Context, string, fsm.Event) { t.Error("the armer fired") }
	cfg.Store = st
	if cfg.Realm == "" {
		cfg.Realm = "5gc"
	}
	if cfg.Storage == "" {
		cfg.Storage = "timers"
	}
	w, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, k := range keys {
		if err := w.Arm(context.Background(), k, fsm.TimerOp{ID: "T", After: time.Hour}); err != nil {
			t.Fatalf("Arm %s: %v", k, err)
		}
	}
	w.writeLayout(context.Background())
	return w
}

// flatTimerBlob is a durable record in the pre-shard layout.
func flatTimerBlob(t *testing.T, entityKey, id string, deadline time.Time) []byte {
	t.Helper()
	blob, err := json.Marshal(durableTimer{
		EntityKey: entityKey, ID: id, Deadline: deadline, EventType: 9,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return blob
}

func keys(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("ue-%d", i)
	}
	return out
}

// Timers land in per-shard storages, not one flat pile. This is the
// whole change: without it a takeover of one shard reads every timer in
// the NF.
func TestTimersArePersistedPerShard(t *testing.T) {
	st := newMemStore()
	armInto(t, st, Config{Shards: 8}, keys(40))

	if st.len() != 40 {
		t.Fatalf("persisted %d timers, want 40", st.len())
	}
	if got := st.storages(); got < 4 {
		t.Fatalf("40 timers landed in %d storages — they are not shard-scoped", got)
	}
}

// THE POINT: recovery reads only the storages this instance owns.
func TestRecoveryListsOnlyOwnedShards(t *testing.T) {
	st := newMemStore()
	armInto(t, st, Config{Shards: 8}, keys(80))

	counting := newCountingLists(st)
	taker, _ := startWheel(t, Config{
		Shards: 8, Store: counting, Realm: "5gc", Storage: "timers",
		Owner: ownOnly(3),
	})
	// One storage listed, not eight — and certainly not the flat one.
	if got := counting.listed(); got != 1 {
		t.Fatalf("recovery listed %d storages, want exactly the 1 owned", got)
	}
	if _, ok := counting.calls[taker.storageFor(3)]; !ok {
		t.Fatalf("did not list the owned shard's storage; listed %v", counting.calls)
	}
	if taker.Pending() == 0 {
		t.Fatal("recovered nothing from the owned shard")
	}
}

// Upgrading from the flat layout: no marker means "everything is in the
// legacy storage", and the first recovery drains it into the per-shard
// ones. Losing these would silently drop every in-flight timer at the
// moment of an upgrade.
func TestMigrationFromTheFlatLayout(t *testing.T) {
	st := newMemStore()
	ctx := context.Background()

	// Write records the OLD way: everything in the base storage, no
	// layout marker.
	for _, k := range keys(20) {
		if err := st.PutRecord(ctx, "5gc", "timers", recordID(k, "T"),
			flatTimerBlob(t, k, "T", time.Now().Add(time.Hour))); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if st.storages() != 1 {
		t.Fatalf("seeded into %d storages, want the single flat one", st.storages())
	}

	taker, _ := startWheel(t, Config{
		Shards: 4, Store: st, Realm: "5gc", Storage: "timers",
	})
	if got := taker.Pending(); got != 20 {
		t.Fatalf("recovered %d of 20 flat records", got)
	}
	// Everything moved out of the flat storage into shard storages.
	if st.len() != 20 {
		t.Fatalf("store holds %d records after migration, want 20 (no duplicates left behind)", st.len())
	}
	if got := st.storages(); got < 2 {
		t.Fatalf("after migration records sit in %d storages — nothing moved", got)
	}
	flatLeft, _ := st.ListRecords(ctx, "5gc", "timers")
	if len(flatLeft) != 0 {
		t.Fatalf("%d records left in the flat storage — they would be re-armed forever", len(flatLeft))
	}
}

// A migration must be IDEMPOTENT: restarting after one must not find
// the records again in the old place.
func TestMigrationIsIdempotent(t *testing.T) {
	st := newMemStore()
	ctx := context.Background()
	for _, k := range keys(12) {
		_ = st.PutRecord(ctx, "5gc", "timers", recordID(k, "T"),
			flatTimerBlob(t, k, "T", time.Now().Add(time.Hour)))
	}
	_, _ = startWheel(t, Config{Shards: 4, Store: st, Realm: "5gc", Storage: "timers"})

	counting := newCountingLists(st)
	second, _ := startWheel(t, Config{
		Shards: 4, Store: counting, Realm: "5gc", Storage: "timers",
	})
	if second.Pending() != 12 {
		t.Fatalf("second start recovered %d of 12", second.Pending())
	}
	if _, listedFlat := counting.calls["timers"]; listedFlat {
		t.Fatal("the second start still read the flat storage — the marker did not stick")
	}
	if st.len() != 12 {
		t.Fatalf("store holds %d after two starts, want 12 — records were duplicated", st.len())
	}
}

// Changing the shard count changes where a record belongs. Left alone
// that strands timers in storages nobody reads, or duplicates them into
// a copy that is re-armed on every future start. The migration moves
// them; every instance scans every old storage, so each record lands
// with whoever owns it now.
func TestReshardMigratesRecords(t *testing.T) {
	st := newMemStore()
	armInto(t, st, Config{Shards: 4}, keys(40))
	before := st.len()

	taker, _ := startWheel(t, Config{
		Shards: 16, Store: st, Realm: "5gc", Storage: "timers",
	})
	if taker.Pending() != before {
		t.Fatalf("recovered %d of %d across a reshard", taker.Pending(), before)
	}
	if st.len() != before {
		t.Fatalf("store holds %d after the reshard, want %d — records were duplicated", st.len(), before)
	}
	// Every record now sits where the NEW mapping says it should.
	for _, k := range keys(40) {
		want := taker.storageForEntity(k)
		recs, _ := st.ListRecords(context.Background(), "5gc", want)
		if _, ok := recs[recordID(k, "T")]; !ok {
			t.Fatalf("%s is not in its new storage %s", k, want)
		}
	}
}

// The marker lives in its own storage so a listing can never mistake it
// for a timer.
func TestLayoutMarkerIsNotAStorageOfTimers(t *testing.T) {
	st := newMemStore()
	w := armInto(t, st, Config{Shards: 4}, keys(5))
	if w.layoutStorage() == w.cfg.Storage {
		t.Fatal("the marker shares the flat timer storage")
	}
	for i := range w.shards {
		if w.layoutStorage() == w.storageFor(i) {
			t.Fatalf("the marker collides with shard %d's storage", i)
		}
	}
	got, ok := w.readLayout(context.Background())
	if !ok || got != 4 {
		t.Fatalf("readLayout = (%d, %v), want (4, true)", got, ok)
	}
}

// Storage names must be stable and distinct per shard — they are a
// durable identifier, so a formatting change silently orphans records.
func TestStorageNamesAreStableAndDistinct(t *testing.T) {
	w, _ := New(Config{
		Fire: func(context.Context, string, fsm.Event) {}, Shards: 4,
		Store: newMemStore(), Realm: "5gc", Storage: "amf-timers",
	})
	if got := w.storageFor(0); got != "amf-timers-000" {
		t.Fatalf("storageFor(0) = %q, want amf-timers-000", got)
	}
	if got := w.storageFor(63); got != "amf-timers-063" {
		t.Fatalf("storageFor(63) = %q, want amf-timers-063", got)
	}
	seen := map[string]bool{}
	for i := range w.shards {
		s := w.storageFor(i)
		if seen[s] {
			t.Fatalf("shard %d reuses storage %s", i, s)
		}
		seen[s] = true
	}
}

// The real deployment case: a reshard across a FLEET. Every instance
// scans every old storage but adopts only what it owns under the new
// mapping, so each record lands with exactly one owner — none lost,
// none duplicated.
func TestReshardAcrossTwoInstances(t *testing.T) {
	st := newMemStore()
	armInto(t, st, Config{Shards: 4}, keys(60))
	before := st.len()

	// Two instances splitting 8 new shards between them.
	a, _ := startWheel(t, Config{
		Shards: 8, Store: st, Realm: "5gc", Storage: "timers",
		Owner: ownEven{},
	})
	b, _ := startWheel(t, Config{
		Shards: 8, Store: st, Realm: "5gc", Storage: "timers",
		Owner: ownOdd{},
	})

	if got := a.Pending() + b.Pending(); got != before {
		t.Fatalf("the fleet recovered %d of %d timers across the reshard", got, before)
	}
	if st.len() != before {
		t.Fatalf("store holds %d after the reshard, want %d — records were duplicated or lost",
			st.len(), before)
	}
	// No instance armed a timer it does not own.
	for i := 0; i < 8; i++ {
		if i%2 == 0 && b.shards[i].len() != 0 {
			t.Fatalf("instance B armed %d timers on even shard %d", b.shards[i].len(), i)
		}
		if i%2 == 1 && a.shards[i].len() != 0 {
			t.Fatalf("instance A armed %d timers on odd shard %d", a.shards[i].len(), i)
		}
	}
	// And nothing was left behind in the old storages.
	for i := 0; i < 4; i++ {
		old := fmt.Sprintf("timers-%03d", i)
		recs, _ := st.ListRecords(context.Background(), "5gc", old)
		for id := range recs {
			var dt durableTimer
			_ = json.Unmarshal(recs[id], &dt)
			if want := a.storageForEntity(dt.EntityKey); want != old {
				t.Fatalf("%s still sits in %s but belongs in %s", id, old, want)
			}
		}
	}
}

type ownEven struct{}

func (ownEven) Owns(shard int) bool { return shard%2 == 0 }

type ownOdd struct{}

func (ownOdd) Owns(shard int) bool { return shard%2 == 1 }
