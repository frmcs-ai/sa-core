// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// keysOnShard finds n entity keys that all hash to shard 0, so a test
// can put two timers on ONE shard deliberately — which is the only way
// to exercise the head-of-line property.
func keysOnShard(w *Wheel, shard, n int) []string {
	var out []string
	for i := 0; len(out) < n; i++ {
		k := fmt.Sprintf("ue-%d", i)
		if w.shardIndexFor(k) == shard {
			out = append(out, k)
		}
	}
	return out
}

// WHAT THE CLOCK/DISPATCH SPLIT ACTUALLY BUYS.
//
// Before it, OnFire ran on the shard's clock goroutine, so a blocked
// handler froze the clock: the shard stopped POPPING, stopped noticing
// new deadlines, and its timers went late by however long the handler
// took (up to FireTimeout — 15s in the SMF).
//
// After it, the clock keeps running. Dispatch is still SERIAL per shard,
// deliberately, because the shard is the ordering unit — so a stalled
// handler does still delay later handlers on the SAME shard. That is a
// real residual limit and it is bounded by FireTimeout; what changed is
// that the wheel's timekeeping no longer degrades with it, other shards
// are untouched, and the delay is now measurable instead of invisible.

// Other shards must be completely unaffected.
func TestSlowHandlerDoesNotDelayOtherShards(t *testing.T) {
	release := make(chan struct{})
	var slowKey string
	var mu sync.Mutex
	var fired []string

	w, err := New(Config{
		Shards:      4,
		FireTimeout: 5 * time.Second,
		Fire: func(_ context.Context, key string, _ fsm.Event) {
			mu.Lock()
			fired = append(fired, key)
			mu.Unlock()
			if key == slowKey {
				<-release
			}
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { close(release); _ = w.Stop(context.Background()) }()

	slow := keysOnShard(w, 0, 1)[0]
	fast := keysOnShard(w, 1, 1)[0]
	slowKey = slow

	ctx := context.Background()
	if err := w.Arm(ctx, slow, fsm.TimerOp{ID: "T", After: 10 * time.Millisecond}); err != nil {
		t.Fatalf("Arm slow: %v", err)
	}
	if err := w.Arm(ctx, fast, fsm.TimerOp{ID: "T", After: 20 * time.Millisecond}); err != nil {
		t.Fatalf("Arm fast: %v", err)
	}

	waitFor(t, 2*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, k := range fired {
			if k == fast {
				return true
			}
		}
		return false
	})
}

// And the stalled shard's CLOCK must keep working: it goes on popping
// due timers into the queue rather than freezing. That is what makes
// lateness bounded and visible instead of unbounded and silent.
func TestSlowHandlerDoesNotFreezeItsShardClock(t *testing.T) {
	release := make(chan struct{})
	w, err := New(Config{
		Shards:        1,
		DispatchQueue: 64,
		FireTimeout:   time.Minute,
		Fire:          func(context.Context, string, fsm.Event) { <-release },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { close(release); _ = w.Stop(context.Background()) }()

	ctx := context.Background()
	const n = 12
	for i := 0; i < n; i++ {
		if err := w.Arm(ctx, fmt.Sprintf("ue-%d", i),
			fsm.TimerOp{ID: "T", After: 10 * time.Millisecond}); err != nil {
			t.Fatalf("Arm: %v", err)
		}
	}
	// The first handler blocks forever. If the clock were on the same
	// goroutine, Pending would stay at n. It must drain to 0 as the
	// clock pops every due timer into the dispatch queue.
	waitFor(t, 2*time.Second, func() bool { return w.Stats().Pending == 0 })
	if d := w.Stats().QueueDepth; d == 0 {
		t.Fatal("nothing queued — the clock did not pop while dispatch was stuck")
	}
}

// The dispatch queue is bounded, so a permanently stuck handler
// eventually applies backpressure rather than growing without limit.
// Blocked is the signal an operator sees for it.
func TestDispatchBackpressureIsCounted(t *testing.T) {
	block := make(chan struct{})
	w, err := New(Config{
		Shards:        1,
		DispatchQueue: 1,
		FireTimeout:   time.Minute,
		Fire:          func(context.Context, string, fsm.Event) { <-block },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { close(block); _ = w.Stop(context.Background()) }()

	ctx := context.Background()
	for i := 0; i < 8; i++ {
		if err := w.Arm(ctx, fmt.Sprintf("ue-%d", i),
			fsm.TimerOp{ID: "T", After: 5 * time.Millisecond}); err != nil {
			t.Fatalf("Arm: %v", err)
		}
	}
	waitFor(t, 2*time.Second, func() bool { return w.Stats().Blocked > 0 })
	if st := w.Stats(); st.QueueCapacity != 1 {
		t.Fatalf("QueueCapacity = %d, want the configured 1", st.QueueCapacity)
	}
}

// stashPastDue persists n ALREADY-EXPIRED timers without firing them.
//
// The armer wheel is built but never Started, so it has no clock and no
// dispatch goroutine — it only writes the durable records. Arming a
// started wheel would fire them itself and delete the records before
// the taker ever saw them.
func stashPastDue(t *testing.T, st Store, n int) {
	t.Helper()
	armer, err := New(Config{
		Fire:    func(context.Context, string, fsm.Event) { t.Error("the armer fired") },
		Shards:  2,
		Store:   st,
		Realm:   "5gc",
		Storage: "timers",
	})
	if err != nil {
		t.Fatalf("New armer: %v", err)
	}
	for i := 0; i < n; i++ {
		if err := armer.Arm(context.Background(), fmt.Sprintf("ue-%d", i),
			fsm.TimerOp{ID: "T", After: -time.Second}); err != nil {
			t.Fatalf("Arm: %v", err)
		}
	}
	// A real armer would have Started, and Start records the storage
	// layout. Without the marker the taker reads "no layout" as "the
	// flat legacy layout" and looks in the wrong storage.
	armer.writeLayout(context.Background())
}

// A takeover must not fire its whole past-due backlog at once: that
// aims a self-inflicted storm at a core that is already an instance
// down. Past-due timers are spread at RecoverRate; future ones keep
// their own deadlines.
func TestRecoverPacesThePastDueBacklog(t *testing.T) {
	st := newMemStore()
	const n = 20
	stashPastDue(t, st, n)

	// 100/s ⇒ 10ms apart, so 20 of them span ~200ms rather than firing
	// in one burst. Start recovers automatically.
	_, f := startWheel(t, Config{
		Shards: 2, Store: st, Realm: "5gc", Storage: "timers",
		RecoverRate: 100,
	})
	time.Sleep(60 * time.Millisecond)
	if got := len(f.all()); got == 0 || got >= n {
		t.Fatalf("after 60ms of a paced recovery %d of %d had fired; "+
			"0 means nothing recovered, %d means it was not paced at all", got, n, n)
	}
	waitFor(t, 5*time.Second, func() bool { return len(f.all()) == n })
}

// Negative disables the cap — a small deployment recovering a handful
// of timers should not be made to wait.
func TestRecoverRateNegativeFiresImmediately(t *testing.T) {
	st := newMemStore()
	stashPastDue(t, st, 5)

	_, f := startWheel(t, Config{
		Shards: 2, Store: st, Realm: "5gc", Storage: "timers",
		RecoverRate: -1,
	})
	waitFor(t, 2*time.Second, func() bool { return len(f.all()) == 5 })
}

func TestStatsReportsDepthAndLateness(t *testing.T) {
	w, _ := startWheel(t, Config{Shards: 4})
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		_ = w.Arm(ctx, fmt.Sprintf("ue-%d", i), fsm.TimerOp{ID: "T", After: time.Hour})
	}
	st := w.Stats()
	if st.Pending != 10 {
		t.Fatalf("Pending = %d, want 10", st.Pending)
	}
	if st.MaxShardPending == 0 || st.MaxShardPending > 10 {
		t.Fatalf("MaxShardPending = %d, want 1..10", st.MaxShardPending)
	}
	if st.QueueCapacity != DefaultDispatchQueue {
		t.Fatalf("QueueCapacity = %d, want the default %d", st.QueueCapacity, DefaultDispatchQueue)
	}
}

// Arming behind the current head must not wake the clock: at 500M the
// arm rate is millions/s and almost all of them are far-future, so an
// unconditional wake makes the shard goroutine spin at the ARM rate
// instead of the expiry rate.
func TestArmBehindTheHeadDoesNotWakeTheClock(t *testing.T) {
	s := newShard(0, 8)
	// Head: due soonest.
	s.upsert(&entry{entityKey: "a", id: "T", deadline: time.Now().Add(time.Minute)})
	<-s.wakeCh // drain the wake the head arm legitimately produced

	s.upsert(&entry{entityKey: "b", id: "T", deadline: time.Now().Add(time.Hour)})
	select {
	case <-s.wakeCh:
		t.Fatal("arming behind the head woke the clock")
	default:
	}

	// And one in FRONT of the head must still wake it, or the clock
	// sleeps past a deadline it does not know about.
	s.upsert(&entry{entityKey: "c", id: "T", deadline: time.Now().Add(time.Second)})
	select {
	case <-s.wakeCh:
	default:
		t.Fatal("arming in front of the head did not wake the clock")
	}
}

// Same rule for cancels — and cancels are the higher-rate operation,
// since they are emitted defensively on ordinary uplink traffic.
func TestCancelBehindTheHeadDoesNotWakeTheClock(t *testing.T) {
	s := newShard(0, 8)
	s.upsert(&entry{entityKey: "a", id: "T", deadline: time.Now().Add(time.Minute)})
	s.upsert(&entry{entityKey: "b", id: "T", deadline: time.Now().Add(time.Hour)})
	for len(s.wakeCh) > 0 {
		<-s.wakeCh
	}
	if removed := s.remove("b", "T"); !removed {
		t.Fatal("remove reported the entry was absent")
	}
	select {
	case <-s.wakeCh:
		t.Fatal("cancelling a non-head timer woke the clock")
	default:
	}
	if removed := s.remove("nobody", "T"); removed {
		t.Fatal("remove reported an absent entry as present")
	}
}
