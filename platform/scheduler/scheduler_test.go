// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package scheduler_test

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/scheduler"
)

// startEtcd matches platform/leader's helper but lives here so the
// scheduler tests are self-contained.
func startEtcd(t *testing.T, ctx context.Context) (endpoint string, teardown func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		// gcr.io/etcd-development is the upstream-published etcd dev
		// image; bitnami's tag manifest disappeared 2026-05-25.
		Image:        "gcr.io/etcd-development/etcd:v3.5.16",
		ExposedPorts: []string{"2379/tcp"},
		Cmd: []string{
			"/usr/local/bin/etcd",
			"--listen-client-urls=http://0.0.0.0:2379",
			"--advertise-client-urls=http://0.0.0.0:2379",
		},
		WaitingFor: wait.ForLog("ready to serve client requests").WithStartupTimeout(60 * time.Second),
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("skip: cannot start etcd container (Docker?): %v", err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("etcd host: %v", err)
	}
	port, err := container.MappedPort(ctx, "2379")
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("etcd port: %v", err)
	}
	endpoint = fmt.Sprintf("%s:%s", host, port.Port())
	return endpoint, func() { _ = testcontainers.TerminateContainer(container) }
}

func newLeader(t *testing.T, ctx context.Context, endpoint string) *leader.Client {
	t.Helper()
	c, err := leader.New(leader.Config{
		Endpoints:        []string{endpoint},
		DialTimeout:      5 * time.Second,
		SessionTTL:       3,
		OperationTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("leader.New: %v", err)
	}
	if err := c.Start(ctx); err != nil {
		t.Fatalf("leader.Start: %v", err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	return c
}

type firedEvent struct {
	entity string
	ev     fsm.Event
	at     time.Time
}

type fireRecorder struct {
	mu     sync.Mutex
	events []firedEvent
	notify chan struct{} // pulsed (non-blocking) after each fire
}

func newFireRecorder(t *testing.T) *fireRecorder {
	t.Helper()
	return &fireRecorder{notify: make(chan struct{}, 64)}
}

func (r *fireRecorder) onFire(_ context.Context, entityKey string, ev fsm.Event) {
	r.mu.Lock()
	r.events = append(r.events, firedEvent{entity: entityKey, ev: ev, at: time.Now()})
	r.mu.Unlock()
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

func (r *fireRecorder) snapshot() []firedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]firedEvent, len(r.events))
	copy(cp, r.events)
	return cp
}

// waitFor blocks until cond() is true or timeout. Returns false on
// timeout. Polls the notify channel so it wakes promptly on each fire.
func (r *fireRecorder) waitFor(cond func() bool, timeout time.Duration) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		if cond() {
			return true
		}
		select {
		case <-r.notify:
		case <-deadline.C:
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func newScheduler(t *testing.T, lc *leader.Client, prefix string, rec *fireRecorder) *scheduler.Scheduler {
	t.Helper()
	s, err := scheduler.New(scheduler.Config{
		Leader:           lc,
		Prefix:           prefix,
		Tick:             100 * time.Millisecond,
		FireTimeout:      2 * time.Second,
		OperationTimeout: 2 * time.Second,
		LeaderRetry:      200 * time.Millisecond,
		OnFire:           rec.onFire,
	})
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("scheduler.Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	return s
}

// --- tests ---

func TestScheduler_ArmAndFire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	lc := newLeader(t, ctx, ep)
	rec := newFireRecorder(t)
	s := newScheduler(t, lc, "/mmt/test1/timers/", rec)

	err := s.Arm(ctx, "supi-001", fsm.TimerOp{
		ID:     "T3550",
		After:  300 * time.Millisecond,
		OnFire: fsm.Event{Type: 42, Data: map[string]any{"k": "v"}},
	})
	if err != nil {
		t.Fatalf("Arm: %v", err)
	}

	if !rec.waitFor(func() bool { return len(rec.snapshot()) >= 1 }, 3*time.Second) {
		t.Fatal("timer never fired")
	}
	fired := rec.snapshot()
	if fired[0].entity != "supi-001" || fired[0].ev.Type != 42 {
		t.Fatalf("fired = %+v", fired[0])
	}
	if fired[0].ev.Data["k"] != "v" {
		t.Fatalf("fired data = %+v", fired[0].ev.Data)
	}
}

func TestScheduler_FireOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	lc := newLeader(t, ctx, ep)
	rec := newFireRecorder(t)
	s := newScheduler(t, lc, "/mmt/test2/timers/", rec)

	// Three timers, armed in reverse-chronological order. Expected
	// fire order: t-100, t-200, t-300 ms.
	for _, tc := range []struct {
		entity string
		after  time.Duration
		ty     int
	}{
		{"ue-c", 300 * time.Millisecond, 3},
		{"ue-a", 100 * time.Millisecond, 1},
		{"ue-b", 200 * time.Millisecond, 2},
	} {
		if err := s.Arm(ctx, tc.entity, fsm.TimerOp{
			ID:     "T",
			After:  tc.after,
			OnFire: fsm.Event{Type: tc.ty},
		}); err != nil {
			t.Fatalf("Arm %s: %v", tc.entity, err)
		}
	}

	if !rec.waitFor(func() bool { return len(rec.snapshot()) >= 3 }, 5*time.Second) {
		t.Fatalf("got %d fires, want 3", len(rec.snapshot()))
	}
	fired := rec.snapshot()
	if !sort.SliceIsSorted(fired, func(i, j int) bool {
		return fired[i].ev.Type < fired[j].ev.Type
	}) {
		gotTypes := make([]int, len(fired))
		for i, f := range fired {
			gotTypes[i] = f.ev.Type
		}
		t.Fatalf("fire order wrong, got types %v", gotTypes)
	}
}

func TestScheduler_Cancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	lc := newLeader(t, ctx, ep)
	rec := newFireRecorder(t)
	s := newScheduler(t, lc, "/mmt/test3/timers/", rec)

	if err := s.Arm(ctx, "supi-002", fsm.TimerOp{
		ID:     "T3560",
		After:  400 * time.Millisecond,
		OnFire: fsm.Event{Type: 99},
	}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	// Cancel before it fires.
	if err := s.Cancel(ctx, "supi-002", "T3560"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	time.Sleep(800 * time.Millisecond) // well past the original fireAt
	if got := len(rec.snapshot()); got != 0 {
		t.Fatalf("fired = %d, want 0 (timer was cancelled)", got)
	}
}

func TestScheduler_CancelMissing_IsNoop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	lc := newLeader(t, ctx, ep)
	rec := newFireRecorder(t)
	s := newScheduler(t, lc, "/mmt/test4/timers/", rec)

	if err := s.Cancel(ctx, "nobody", "ghost"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
}

func TestScheduler_ReArmReplaces(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	lc := newLeader(t, ctx, ep)
	rec := newFireRecorder(t)
	s := newScheduler(t, lc, "/mmt/test5/timers/", rec)

	// Arm with a far-future fireAt.
	if err := s.Arm(ctx, "supi-003", fsm.TimerOp{
		ID:     "T",
		After:  3 * time.Second,
		OnFire: fsm.Event{Type: 1},
	}); err != nil {
		t.Fatalf("Arm 1: %v", err)
	}
	// Re-arm same (entity, id) with a near-future fireAt and DIFFERENT
	// OnFire type. Only ONE fire should occur — the new one.
	if err := s.Arm(ctx, "supi-003", fsm.TimerOp{
		ID:     "T",
		After:  200 * time.Millisecond,
		OnFire: fsm.Event{Type: 2},
	}); err != nil {
		t.Fatalf("Arm 2: %v", err)
	}

	if !rec.waitFor(func() bool { return len(rec.snapshot()) >= 1 }, 2*time.Second) {
		t.Fatal("timer never fired")
	}
	// Give the original fireAt time to pass; verify no second fire.
	time.Sleep(3500 * time.Millisecond)
	fired := rec.snapshot()
	if len(fired) != 1 {
		t.Fatalf("fires = %d, want 1 (re-arm should have replaced)", len(fired))
	}
	if fired[0].ev.Type != 2 {
		t.Fatalf("fired type = %d, want 2 (latest arm)", fired[0].ev.Type)
	}
}

func TestScheduler_ArmCancelOp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	lc := newLeader(t, ctx, ep)
	rec := newFireRecorder(t)
	s := newScheduler(t, lc, "/mmt/test6/timers/", rec)

	if err := s.Arm(ctx, "supi-004", fsm.TimerOp{
		ID:     "T",
		After:  300 * time.Millisecond,
		OnFire: fsm.Event{Type: 7},
	}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	// TimerOp with Cancel=true should route through to Cancel.
	if err := s.Arm(ctx, "supi-004", fsm.TimerOp{ID: "T", Cancel: true}); err != nil {
		t.Fatalf("Arm cancel: %v", err)
	}
	time.Sleep(700 * time.Millisecond)
	if got := len(rec.snapshot()); got != 0 {
		t.Fatalf("fired = %d, want 0 (Arm with Cancel must cancel)", got)
	}
}

func TestScheduler_OnlyLeaderFires(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	// Two leader clients (two replicas) competing for the same prefix.
	lc1 := newLeader(t, ctx, ep)
	lc2 := newLeader(t, ctx, ep)
	rec1 := newFireRecorder(t)
	rec2 := newFireRecorder(t)
	const prefix = "/mmt/test7/timers/"
	s1 := newScheduler(t, lc1, prefix, rec1)
	_ = newScheduler(t, lc2, prefix, rec2)

	// Give them a moment to settle leadership.
	time.Sleep(500 * time.Millisecond)

	if err := s1.Arm(ctx, "supi-005", fsm.TimerOp{
		ID:     "T",
		After:  300 * time.Millisecond,
		OnFire: fsm.Event{Type: 1},
	}); err != nil {
		t.Fatalf("Arm: %v", err)
	}

	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		if len(rec1.snapshot())+len(rec2.snapshot()) >= 1 {
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("no fire across either replica")
		case <-time.After(50 * time.Millisecond):
		}
	}
	total1, total2 := len(rec1.snapshot()), len(rec2.snapshot())
	if total1+total2 != 1 {
		t.Fatalf("total fires = %d (rec1=%d rec2=%d), want exactly 1",
			total1+total2, total1, total2)
	}
}

func TestScheduler_FailoverOnLeaderStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	lc1 := newLeader(t, ctx, ep)
	rec1 := newFireRecorder(t)
	const prefix = "/mmt/test8/timers/"
	s1 := newScheduler(t, lc1, prefix, rec1)

	// Arm a timer that fires well after the leader stepdown.
	if err := s1.Arm(ctx, "supi-006", fsm.TimerOp{
		ID:     "T3550",
		After:  5 * time.Second,
		OnFire: fsm.Event{Type: 1},
	}); err != nil {
		t.Fatalf("Arm: %v", err)
	}

	// Stop the leader (and its leader client) BEFORE the timer fires.
	if err := s1.Stop(ctx); err != nil {
		t.Fatalf("s1.Stop: %v", err)
	}
	if err := lc1.Stop(ctx); err != nil {
		t.Fatalf("lc1.Stop: %v", err)
	}

	// New replica joins. It should win the election (the old lease
	// auto-expires after SessionTTL seconds — set to 3 in newLeader)
	// and pick up the persisted timer.
	lc2 := newLeader(t, ctx, ep)
	rec2 := newFireRecorder(t)
	_ = newScheduler(t, lc2, prefix, rec2)

	if !rec2.waitFor(func() bool { return len(rec2.snapshot()) >= 1 }, 15*time.Second) {
		t.Fatalf("peer never fired the persisted timer (rec1 saw %d, rec2 saw %d)",
			len(rec1.snapshot()), len(rec2.snapshot()))
	}
	if len(rec1.snapshot()) != 0 {
		t.Fatalf("original leader fired after stop: %+v", rec1.snapshot())
	}
}

func TestScheduler_ArmBeforeStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	lc := newLeader(t, ctx, ep)
	rec := newFireRecorder(t)
	s, err := scheduler.New(scheduler.Config{
		Leader:           lc,
		Prefix:           "/mmt/test9/timers/",
		Tick:             100 * time.Millisecond,
		FireTimeout:      2 * time.Second,
		OperationTimeout: 2 * time.Second,
		LeaderRetry:      200 * time.Millisecond,
		OnFire:           rec.onFire,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Arm(ctx, "x", fsm.TimerOp{ID: "T", After: time.Second, OnFire: fsm.Event{}}); !errors.Is(err, scheduler.ErrNotStarted) {
		t.Fatalf("err = %v, want ErrNotStarted", err)
	}
}

func TestScheduler_ConfigValidate(t *testing.T) {
	// Without Leader.
	if _, err := scheduler.New(scheduler.Config{Prefix: "/p/", OnFire: func(context.Context, string, fsm.Event) {}}); err == nil {
		t.Fatal("want error for missing Leader")
	}
	// Without Prefix.
	if _, err := scheduler.New(scheduler.Config{Leader: &leader.Client{}, OnFire: func(context.Context, string, fsm.Event) {}}); err == nil {
		t.Fatal("want error for missing Prefix")
	}
	// Without OnFire.
	if _, err := scheduler.New(scheduler.Config{Leader: &leader.Client{}, Prefix: "/p/"}); err == nil {
		t.Fatal("want error for missing OnFire")
	}
}

// Helper for assert-via-etcd debugging.
func dumpPrefix(t *testing.T, cli *clientv3.Client, prefix string) {
	t.Helper()
	resp, err := cli.Get(context.Background(), prefix, clientv3.WithPrefix())
	if err != nil {
		t.Logf("dump %q: %v", prefix, err)
		return
	}
	for _, kv := range resp.Kvs {
		t.Logf("  %s = %s", string(kv.Key), string(kv.Value))
	}
}

var _ = dumpPrefix // keep helper exported-shaped without complaint
