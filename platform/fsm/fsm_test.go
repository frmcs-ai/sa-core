// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package fsm

import (
	"sync"
	"testing"
	"time"
)

// Toy state/event enums for testing.
type tstate int

const (
	sA tstate = iota
	sB
	sC
)

func (s tstate) String() string {
	return [...]string{"A", "B", "C"}[s]
}

const (
	evGoB = iota
	evGoC
	evQuery
	evTimerFired
)

func TestBasic_EventDrivesTransition(t *testing.T) {
	h := func(st State, ev Event) Action {
		switch ev.Type {
		case evGoB:
			return Action{Next: sB}
		case evGoC:
			return Action{Next: sC}
		}
		return Action{}
	}
	m := New("toy", sA, h, 0)
	m.Start()
	defer m.Stop()

	m.Send(Event{Type: evGoB})
	// Give the loop a moment.
	time.Sleep(5 * time.Millisecond)
	if got := m.State(); got != sB {
		t.Fatalf("state = %s, want B", got)
	}

	m.Send(Event{Type: evGoC})
	time.Sleep(5 * time.Millisecond)
	if got := m.State(); got != sC {
		t.Fatalf("state = %s, want C", got)
	}
}

func TestSyncReply(t *testing.T) {
	h := func(st State, ev Event) Action {
		if ev.Type == evQuery {
			return Action{Reply: "current=" + st.String()}
		}
		return Action{}
	}
	m := New("toy", sA, h, 0)
	m.Start()
	defer m.Stop()

	reply := make(chan any, 1)
	m.Send(Event{Type: evQuery, Reply: reply})
	select {
	case got := <-reply:
		if got != "current=A" {
			t.Fatalf("reply = %v, want current=A", got)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("reply channel not written")
	}
}

func TestReplyAlwaysFires_EvenWhenHandlerIgnoresEvent(t *testing.T) {
	// If the caller provides Reply but the handler returns Action{}
	// (no Reply set), the machine must still write nil so the caller
	// doesn't hang forever.
	h := func(st State, ev Event) Action { return Action{} }
	m := New("toy", sA, h, 0)
	m.Start()
	defer m.Stop()

	reply := make(chan any, 1)
	m.Send(Event{Type: 999, Reply: reply})
	select {
	case got := <-reply:
		if got != nil {
			t.Fatalf("reply = %v, want nil", got)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("reply channel not written — caller would hang")
	}
}

func TestTimer_FiresAsEvent(t *testing.T) {
	h := func(st State, ev Event) Action {
		switch ev.Type {
		case evGoB:
			return Action{
				Next: sB,
				Timers: []TimerOp{{
					ID:     "t1",
					After:  20 * time.Millisecond,
					OnFire: Event{Type: evTimerFired},
				}},
			}
		case evTimerFired:
			return Action{Next: sC}
		}
		return Action{}
	}
	m := New("toy", sA, h, 0)
	m.Start()
	defer m.Stop()

	m.Send(Event{Type: evGoB})
	// Poll for the timer-driven transition.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if m.State() == sC {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("state = %s, want C (timer should have fired)", m.State())
}

func TestTimer_CancelledBeforeFire(t *testing.T) {
	h := func(st State, ev Event) Action {
		switch ev.Type {
		case evGoB:
			return Action{
				Next: sB,
				Timers: []TimerOp{{
					ID:     "t1",
					After:  50 * time.Millisecond,
					OnFire: Event{Type: evTimerFired},
				}},
			}
		case evGoC:
			// Cancel the armed timer before it fires.
			return Action{Timers: []TimerOp{{ID: "t1", Cancel: true}}}
		case evTimerFired:
			return Action{Next: sC}
		}
		return Action{}
	}
	m := New("toy", sA, h, 0)
	m.Start()
	defer m.Stop()

	m.Send(Event{Type: evGoB})
	time.Sleep(10 * time.Millisecond)
	m.Send(Event{Type: evGoC}) // cancel
	time.Sleep(100 * time.Millisecond)
	if got := m.State(); got != sB {
		t.Fatalf("state = %s, want B (timer was cancelled)", got)
	}
}

func TestStop_CancelsOutstandingTimers(t *testing.T) {
	fired := make(chan struct{}, 1)
	h := func(st State, ev Event) Action {
		if ev.Type == evGoB {
			return Action{
				Next: sB,
				Timers: []TimerOp{{
					ID:     "t1",
					After:  30 * time.Millisecond,
					OnFire: Event{Type: evTimerFired},
				}},
			}
		}
		if ev.Type == evTimerFired {
			fired <- struct{}{}
		}
		return Action{}
	}
	m := New("toy", sA, h, 0)
	m.Start()
	m.Send(Event{Type: evGoB})
	time.Sleep(5 * time.Millisecond)
	m.Stop() // must cancel t1 before it can fire

	select {
	case <-fired:
		t.Fatal("timer fired after Stop()")
	case <-time.After(80 * time.Millisecond):
		// good — didn't fire
	}
}

func TestConcurrentSenders_SerializedByLoop(t *testing.T) {
	// Many goroutines sending events must not cause data races on
	// the internal counter kept in handler closure state.
	var count int
	h := func(st State, ev Event) Action {
		if ev.Type == evGoB {
			count++ // safe — only the loop goroutine calls this
		}
		return Action{}
	}
	m := New("toy", sA, h, 256)
	m.Start()
	defer m.Stop()

	const senders = 16
	const perSender = 100
	var wg sync.WaitGroup
	wg.Add(senders)
	for i := 0; i < senders; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < perSender; j++ {
				m.Send(Event{Type: evGoB})
			}
		}()
	}
	wg.Wait()

	// Drain: send a sync reply and wait for it.
	drained := make(chan any, 1)
	m.Send(Event{Type: evQuery, Reply: drained})
	// Handler doesn't set Reply for evQuery here, but the machine
	// writes nil per the always-reply contract.
	select {
	case <-drained:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("drain event never dispatched")
	}

	if count != senders*perSender {
		t.Fatalf("count = %d, want %d (loop may have lost events or raced)", count, senders*perSender)
	}
}
