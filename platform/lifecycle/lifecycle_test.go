// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package lifecycle

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeComponent is a test Component that records Start and Stop events
// to a shared sequence so tests can assert ordering.
type fakeComponent struct {
	name     string
	seq      *sequence
	startErr error
	stopErr  error
	// onStart, if non-nil, runs synchronously inside Start after the
	// "started" event is recorded — used to simulate background work
	// the lifecycle doesn't manage directly.
	onStart func(ctx context.Context)
}

func (f *fakeComponent) Name() string { return f.name }
func (f *fakeComponent) Start(ctx context.Context) error {
	if f.startErr != nil {
		return f.startErr
	}
	f.seq.record("start:" + f.name)
	if f.onStart != nil {
		f.onStart(ctx)
	}
	return nil
}
func (f *fakeComponent) Stop(ctx context.Context) error {
	if f.stopErr != nil {
		f.seq.record("stop-err:" + f.name)
		return f.stopErr
	}
	f.seq.record("stop:" + f.name)
	return nil
}

type sequence struct {
	mu     sync.Mutex
	events []string
}

func (s *sequence) record(e string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
}
func (s *sequence) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.events))
	copy(out, s.events)
	return out
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 1}))
}

func TestRun_StartsInOrderStopsInReverse(t *testing.T) {
	seq := &sequence{}
	m := New(Logger(quietLogger()), ShutdownTimeout(2*time.Second))
	m.Register(&fakeComponent{name: "a", seq: seq})
	m.Register(&fakeComponent{name: "b", seq: seq})
	m.Register(&fakeComponent{name: "c", seq: seq})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()

	// Wait for all starts (poll briefly).
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if len(seq.snapshot()) >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	got := seq.snapshot()
	want := []string{"start:a", "start:b", "start:c", "stop:c", "stop:b", "stop:a"}
	if !equalSlices(got, want) {
		t.Errorf("event order mismatch\n got: %v\nwant: %v", got, want)
	}
}

func TestRun_RollsBackOnStartFailure(t *testing.T) {
	seq := &sequence{}
	// StartRetryFor(0): this test asserts the ROLLBACK, not the wait.
	// With the default 90s window a permanently-failing component is
	// retried for 90s first, which would make this test look hung.
	m := New(Logger(quietLogger()), ShutdownTimeout(2*time.Second), StartRetryFor(0))
	m.Register(&fakeComponent{name: "a", seq: seq})
	m.Register(&fakeComponent{name: "b", seq: seq})
	// c fails — a and b should roll back in reverse.
	m.Register(&fakeComponent{name: "c", seq: seq, startErr: errors.New("boom")})
	m.Register(&fakeComponent{name: "d", seq: seq}) // should never start

	err := m.Run(context.Background())
	if err == nil {
		t.Fatal("Run should have errored on c.Start failure")
	}
	if !strings.Contains(err.Error(), "start c") {
		t.Errorf("error should mention which component failed, got: %v", err)
	}

	got := seq.snapshot()
	want := []string{"start:a", "start:b", "stop:b", "stop:a"}
	if !equalSlices(got, want) {
		t.Errorf("rollback order mismatch\n got: %v\nwant: %v", got, want)
	}
}

func TestRun_ReportsFirstStopError(t *testing.T) {
	seq := &sequence{}
	m := New(Logger(quietLogger()), ShutdownTimeout(2*time.Second))
	m.Register(&fakeComponent{name: "a", seq: seq})
	m.Register(&fakeComponent{name: "b", seq: seq, stopErr: errors.New("drain failed")})
	m.Register(&fakeComponent{name: "c", seq: seq})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	for len(seq.snapshot()) < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	err := <-done
	if err == nil {
		t.Fatal("Run should have returned the Stop error")
	}
	if !strings.Contains(err.Error(), "stop b") {
		t.Errorf("error should mention failing component, got: %v", err)
	}

	// Even though b's Stop returned an error, a's Stop should still have run.
	got := seq.snapshot()
	if !contains(got, "stop:a") {
		t.Errorf("a.Stop should have run despite b's failure, got: %v", got)
	}
}

func TestRun_HonoursContext(t *testing.T) {
	m := New(Logger(quietLogger()), ShutdownTimeout(time.Second))
	seq := &sequence{}
	m.Register(&fakeComponent{name: "a", seq: seq})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()

	for len(seq.snapshot()) < 1 {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after ctx cancel")
	}
}

func TestRun_HonoursSIGTERM(t *testing.T) {
	m := New(Logger(quietLogger()), ShutdownTimeout(time.Second))
	seq := &sequence{}
	m.Register(&fakeComponent{name: "a", seq: seq})

	done := make(chan error, 1)
	go func() { done <- m.Run(context.Background()) }()

	for len(seq.snapshot()) < 1 {
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("kill: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after SIGTERM")
	}
}

func TestRegister_DuplicateNamePanics(t *testing.T) {
	m := New(Logger(quietLogger()))
	m.Register(&fakeComponent{name: "a"})
	defer func() {
		if recover() == nil {
			t.Error("duplicate name should panic")
		}
	}()
	m.Register(&fakeComponent{name: "a"})
}

func TestRegister_AfterRunPanics(t *testing.T) {
	m := New(Logger(quietLogger()), ShutdownTimeout(100*time.Millisecond))
	seq := &sequence{}

	// gate blocks "a"'s Start until released, guaranteeing Run is past
	// the m.running=true point before we attempt the late Register.
	gateReached := make(chan struct{})
	gateRelease := make(chan struct{})
	m.Register(&fakeComponent{
		name: "a",
		seq:  seq,
		onStart: func(ctx context.Context) {
			close(gateReached)
			<-gateRelease
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	<-gateReached // Run has called a.Start; m.running is true.

	var panicked atomic.Bool
	func() {
		defer func() {
			if recover() != nil {
				panicked.Store(true)
			}
		}()
		m.Register(&fakeComponent{name: "late", seq: seq})
	}()
	if !panicked.Load() {
		t.Error("Register after Run should panic")
	}

	close(gateRelease)
	cancel()
	<-done
}

func TestRun_TwiceErrors(t *testing.T) {
	m := New(Logger(quietLogger()), ShutdownTimeout(100*time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = m.Run(ctx) }()
	time.Sleep(50 * time.Millisecond) // let the first Run claim m.running

	err := m.Run(context.Background())
	if err == nil {
		t.Error("second Run should return error")
	}
}

// equalSlices is a tiny helper because t.Errorf prefers a single comparison.
func equalSlices(a, b []string) bool {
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

func contains(s []string, want string) bool {
	for _, v := range s {
		if v == want {
			return true
		}
	}
	return false
}

// TestRun_RetriesTransientStartFailure is the regression guard for the
// crash-loop this fixed: UDR/PCF/CHF each restarted 2-3 times on the
// 2026-08-16 bring-up purely because they started before Postgres
// accepted connections. A dependency that is not up YET must be waited
// for, not treated as fatal.
func TestRun_RetriesTransientStartFailure(t *testing.T) {
	// Fails twice, then succeeds — a Postgres that finishes its own boot
	// a few seconds after ours.
	var attempts int
	m := New(Logger(quietLogger()), ShutdownTimeout(2*time.Second),
		StartRetryEvery(10*time.Millisecond), StartRetryFor(2*time.Second))
	m.Register(&countingStarter{name: "flaky", failFor: 2, attempts: &attempts})

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(150 * time.Millisecond); cancel() }()
	if err := m.Run(ctx); err != nil {
		t.Fatalf("Run should have succeeded once the dependency came up, got: %v", err)
	}
	if attempts != 3 {
		t.Errorf("expected 3 start attempts (2 failures then success), got %d", attempts)
	}
}

// countingStarter fails its first failFor Start calls, then succeeds.
type countingStarter struct {
	name     string
	failFor  int
	attempts *int
}

func (c *countingStarter) Name() string { return c.name }
func (c *countingStarter) Start(context.Context) error {
	*c.attempts++
	if *c.attempts <= c.failFor {
		return errors.New("initial ping: dial error")
	}
	return nil
}
func (c *countingStarter) Stop(context.Context) error { return nil }
