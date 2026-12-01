// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeConn is the minimum IncomingConn the mailbox key needs.
type fakeConn struct{ addr string }

func (f *fakeConn) Send([]byte, int) error     { return nil }
func (f *fakeConn) Recv() ([]byte, int, error) { select {} }
func (f *fakeConn) RemoteAddr() string         { return f.addr }
func (f *fakeConn) Close() error               { return nil }

// The ordering contract: items with the same (association, stream)
// key are handled strictly in enqueue order; items on different keys
// proceed concurrently — one slow key must not stall another.
func TestMailboxPerKeySerialCrossKeyConcurrent(t *testing.T) {
	m := newMailbox(64, 128)
	var mu sync.Mutex
	seen := map[string][]int{}
	var maxConcurrent, cur atomic.Int64
	m.start(func(it mailboxItem) {
		c := cur.Add(1)
		for {
			old := maxConcurrent.Load()
			if c <= old || maxConcurrent.CompareAndSwap(old, c) {
				break
			}
		}
		time.Sleep(3 * time.Millisecond) // a "procedure"
		mu.Lock()
		seen[it.conn.RemoteAddr()] = append(seen[it.conn.RemoteAddr()], it.stream)
		mu.Unlock()
		cur.Add(-1)
	})
	defer m.stop()

	// Two associations, each sending 20 PDUs on stream 1 tagged by
	// order (we abuse the stream field as the sequence tag on the same
	// key by keeping the KEY constant via a fixed stream and encoding
	// order in data instead — simpler: use distinct conns as keys and
	// record arrival order per conn).
	ctx := context.Background()
	a, b := &fakeConn{"10.0.0.1:38412"}, &fakeConn{"10.0.0.2:38412"}
	for i := 0; i < 20; i++ {
		if !m.enqueue(mailboxItem{ctx: ctx, conn: a, data: nil, stream: 1}) {
			t.Fatal("enqueue refused")
		}
		if !m.enqueue(mailboxItem{ctx: ctx, conn: b, data: nil, stream: 1}) {
			t.Fatal("enqueue refused")
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for m.Depth() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if d := m.Depth(); d != 0 {
		t.Fatalf("mailbox depth %d after drain", d)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen[a.addr]) != 20 || len(seen[b.addr]) != 20 {
		t.Fatalf("handled a=%d b=%d, want 20/20", len(seen[a.addr]), len(seen[b.addr]))
	}
	// Two keys hash to two workers (with 64 workers a collision is
	// possible but improbable; if it happens concurrency is 1 and the
	// test would flag it — that is acceptable signal, not flakiness,
	// since the keys are fixed strings and the hash is deterministic).
	if maxConcurrent.Load() < 2 {
		t.Fatalf("max concurrent = %d, want >= 2 (cross-key work serialised)", maxConcurrent.Load())
	}
}

// Same key ⇒ strictly serial: the handler must never observe two
// in-flight items for one (association, stream).
func TestMailboxSameKeyIsSerial(t *testing.T) {
	m := newMailbox(8, 64)
	var inflight, violations atomic.Int64
	var order []int
	var mu sync.Mutex
	m.start(func(it mailboxItem) {
		if inflight.Add(1) > 1 {
			violations.Add(1)
		}
		time.Sleep(2 * time.Millisecond)
		mu.Lock()
		order = append(order, int(it.data[0]))
		mu.Unlock()
		inflight.Add(-1)
	})
	defer m.stop()
	c := &fakeConn{"10.0.0.9:38412"}
	for i := 0; i < 30; i++ {
		m.enqueue(mailboxItem{ctx: context.Background(), conn: c, data: []byte{byte(i)}, stream: 3})
	}
	deadline := time.Now().Add(5 * time.Second)
	for m.Depth() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if violations.Load() != 0 {
		t.Fatalf("%d concurrent handlings on one key", violations.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	for i, v := range order {
		if v != i {
			t.Fatalf("order broken at %d: got %v", i, order)
		}
	}
}

// Backpressure: a full worker queue blocks enqueue (does not drop, does
// not grow) until the worker frees a slot; ctx cancellation unblocks.
func TestMailboxBackpressureBlocksAndCtxUnblocks(t *testing.T) {
	m := newMailbox(1, 2)
	release := make(chan struct{})
	m.start(func(mailboxItem) { <-release })
	defer func() { close(release); m.stop() }()

	c := &fakeConn{"10.0.0.5:38412"}
	// 1 in the worker + 2 queued = 3 accepted immediately.
	for i := 0; i < 3; i++ {
		if !m.enqueue(mailboxItem{ctx: context.Background(), conn: c, stream: 1}) {
			t.Fatalf("enqueue %d refused", i)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	ok := m.enqueue(mailboxItem{ctx: ctx, conn: c, stream: 1})
	if ok {
		t.Fatal("4th enqueue accepted on a full queue")
	}
	if time.Since(start) < 40*time.Millisecond {
		t.Fatalf("enqueue returned in %v — did not block on the full queue", time.Since(start))
	}
	if d := m.Depth(); d != 3 {
		t.Fatalf("depth %d, want 3 = 1 in progress + 2 parked (the refused item must not be counted)", d)
	}
}

// After stop, enqueue refuses so the caller falls back to inline
// dispatch — nothing received is silently dropped.
func TestMailboxRefusesAfterStop(t *testing.T) {
	m := newMailbox(2, 4)
	m.start(func(mailboxItem) {})
	m.stop()
	if m.enqueue(mailboxItem{ctx: context.Background(), conn: &fakeConn{"x"}, stream: 1}) {
		t.Fatal("enqueue accepted after stop")
	}
}
