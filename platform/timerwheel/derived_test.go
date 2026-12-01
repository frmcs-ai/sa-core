// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

func derivedIs(ids ...string) func(string) bool {
	set := map[string]bool{}
	for _, id := range ids {
		set[id] = true
	}
	return func(id string) bool { return set[id] }
}

// THE WHOLE POINT: a derived timer costs ZERO durable writes. At 500M
// the AMF's reachability timers are one write per idle transition, i.e.
// per Service Request — the largest single write in the core — and every
// one of them re-records a deadline the UE context already implies.
func TestDerivedTimersAreNeverPersisted(t *testing.T) {
	st := newMemStore()
	w, _ := startWheel(t, Config{
		Store: st, Realm: "5gc", Storage: "timers",
		IsDerived: derivedIs("MOBILE-REACHABLE"),
	})
	ctx := context.Background()

	for i := 0; i < 50; i++ {
		if err := w.Arm(ctx, fmt.Sprintf("ue-%d", i),
			fsm.TimerOp{ID: "MOBILE-REACHABLE", After: time.Hour}); err != nil {
			t.Fatalf("Arm: %v", err)
		}
	}
	if st.len() != 0 {
		t.Fatalf("derived timers wrote %d durable records, want 0", st.len())
	}
	if w.Pending() != 50 {
		t.Fatalf("pending = %d, want 50 — derived timers must still be ARMED", w.Pending())
	}

	// Cancelling costs nothing either — and cancels are the higher-rate
	// half, emitted on every uplink from a CM-IDLE UE.
	for i := 0; i < 50; i++ {
		if err := w.Cancel(ctx, fmt.Sprintf("ue-%d", i), "MOBILE-REACHABLE"); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
	}
	if st.len() != 0 {
		t.Fatalf("cancelling derived timers wrote %d records, want 0", st.len())
	}
}

// Derived-ness is PER TIMER ID, not per wheel: the same wheel carries
// the AMF's durable per-procedure timers alongside the derived ones.
func TestDurableAndDerivedCoexistOnOneWheel(t *testing.T) {
	st := newMemStore()
	w, _ := startWheel(t, Config{
		Store: st, Realm: "5gc", Storage: "timers",
		IsDerived: derivedIs("MOBILE-REACHABLE"),
	})
	ctx := context.Background()
	_ = w.Arm(ctx, "ue-1", fsm.TimerOp{ID: "MOBILE-REACHABLE", After: time.Hour})
	_ = w.Arm(ctx, "ue-1", fsm.TimerOp{ID: "T3560", After: time.Hour})

	if st.len() != 1 {
		t.Fatalf("store has %d records, want exactly 1 (T3560 durable, MOBILE-REACHABLE derived)", st.len())
	}
	if w.Pending() != 2 {
		t.Fatalf("pending = %d, want 2", w.Pending())
	}
}

// Firing a derived timer must not attempt a delete either — there is
// nothing to delete, and a spurious delete is a round trip per expiry.
func TestFiringADerivedTimerTouchesNoStore(t *testing.T) {
	st := &countingStore{memStore: newMemStore()}
	w, f := startWheel(t, Config{
		Store: st, Realm: "5gc", Storage: "timers",
		IsDerived: derivedIs("MOBILE-REACHABLE"),
	})
	_ = w.Arm(context.Background(), "ue-1",
		fsm.TimerOp{ID: "MOBILE-REACHABLE", After: 10 * time.Millisecond})
	waitFor(t, 2*time.Second, func() bool { return len(f.all()) == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := st.deletes(); n != 0 {
		t.Fatalf("firing a derived timer issued %d store deletes, want 0", n)
	}
}

type countingStore struct {
	*memStore
	del int64
}

func (c *countingStore) DeleteRecord(ctx context.Context, realm, storage, id string) error {
	c.memStore.mu.Lock()
	c.del++
	c.memStore.mu.Unlock()
	return c.memStore.DeleteRecord(ctx, realm, storage, id)
}

func (c *countingStore) deletes() int64 {
	c.memStore.mu.Lock()
	defer c.memStore.mu.Unlock()
	return c.del
}

// Recovery rebuilds them from the NF's own records instead of ours.
func TestRecoverRebuildsDerivedTimers(t *testing.T) {
	st := newMemStore()
	deadline := time.Now().Add(time.Hour)

	w, _ := startWheel(t, Config{
		Store: st, Realm: "5gc", Storage: "timers",
		IsDerived: derivedIs("MOBILE-REACHABLE"),
		Rederive: func(_ context.Context, arm DerivedArmFunc) (int, error) {
			n := 0
			for i := 0; i < 5; i++ {
				if arm(fmt.Sprintf("ue-%d", i), "MOBILE-REACHABLE", deadline, fsm.Event{Type: 7}) {
					n++
				}
			}
			return n, nil
		},
	})
	// Start already ran Recover, which ran Rederive.
	if got := w.Pending(); got != 5 {
		t.Fatalf("pending = %d after start, want the 5 rebuilt timers", got)
	}
	if st.len() != 0 {
		t.Fatalf("rebuilding wrote %d durable records, want 0", st.len())
	}
}

// Rederive must run even with no store: a derived timer never needed
// one, so an in-memory wheel can still recover its supervision.
func TestRederiveRunsWithoutAStore(t *testing.T) {
	w, _ := startWheel(t, Config{
		IsDerived: derivedIs("MOBILE-REACHABLE"),
		Rederive: func(_ context.Context, arm DerivedArmFunc) (int, error) {
			arm("ue-1", "MOBILE-REACHABLE", time.Now().Add(time.Hour), fsm.Event{Type: 7})
			return 1, nil
		},
	})
	if got := w.Pending(); got != 1 {
		t.Fatalf("pending = %d, want 1 — rederive skipped on a non-durable wheel", got)
	}
}

// The arm function enforces ownership so the walking NF never has to
// know about shards.
func TestDerivedArmRefusesUnownedShards(t *testing.T) {
	var refused int
	w, _ := startWheel(t, Config{
		Shards:    4,
		Owner:     ownOnly(0),
		IsDerived: derivedIs("MOBILE-REACHABLE"),
		Rederive: func(_ context.Context, arm DerivedArmFunc) (int, error) {
			n := 0
			for i := 0; i < 40; i++ {
				if arm(fmt.Sprintf("ue-%d", i), "MOBILE-REACHABLE",
					time.Now().Add(time.Hour), fsm.Event{Type: 7}) {
					n++
				} else {
					refused++
				}
			}
			return n, nil
		},
	})
	if refused == 0 {
		t.Fatal("nothing was refused — ownership was not enforced")
	}
	if w.Pending() == 0 || w.Pending() >= 40 {
		t.Fatalf("pending = %d, want a strict subset of 40 (one shard of four)", w.Pending())
	}
	// Everything armed really is on the owned shard.
	for i := 1; i < 4; i++ {
		if n := w.shards[i].len(); n != 0 {
			t.Fatalf("shard %d holds %d timers but is not owned", i, n)
		}
	}
}

// A rederive failure must surface: silently coming up with no
// reachability supervision would leave every idle UE unsupervised with
// nothing in the logs to say so.
func TestRederiveFailureIsReported(t *testing.T) {
	w, err := New(Config{
		Fire:      func(context.Context, string, fsm.Event) {},
		IsDerived: derivedIs("MOBILE-REACHABLE"),
		Rederive: func(context.Context, DerivedArmFunc) (int, error) {
			return 0, errors.New("udsf down")
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, rerr := w.Recover(context.Background()); rerr == nil {
		t.Fatal("a failed rederive was reported as a successful recovery")
	}
}
