// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// mailbox.go — takes inbound NGAP dispatch OFF the per-association SCTP
// receive loop, so one UE's slow procedure cannot block every other UE
// on the same gNB.
//
// # THE PROBLEM IT FIXES
//
// serveConn used to call dispatch() synchronously between Recv()s. For
// most NAS procedures that is a few-millisecond UDSF round trip and
// nobody notices. For PDU Session Establishment the gmm handler makes a
// synchronous Nsmf CreateSMContext — the SMF's whole chain (UDM → IPAM
// → PCF → PFCP → CHF → UDSF → N1N2 callback), 80–150 ms — and then the
// gNB's PDU Session Resource Setup Response comes back on the SAME
// association and blocks it again for UpdateSmContext. Two chained
// round trips ≈ 250–350 ms per session, during which every other UE
// behind that gNB waits: head-of-line blocking on N2. Measured at the
// 10k-cp rung as ~3 PDU sessions/s per gNB regardless of offered rate,
// with the SMF at ~30 millicores. Registration was unaffected, which is
// why it took a rung dedicated to PDU establishment to see it.
//
// # THE ORDERING CONTRACT
//
// TS 38.412 §7: NG-C non-UE-associated signalling rides SCTP stream 0;
// each UE's UE-associated signalling rides ONE stream ≠ 0 for the life
// of the UE-association. SCTP itself only orders delivery WITHIN a
// stream. So processing distinct (association, stream) pairs
// concurrently is exactly as ordered as the transport already is, and
// processing one pair serially preserves every guarantee the gNB relied
// on. That is the mailbox key: (conn, stream) → one serial worker.
//
// Concurrency = number of streams the gNB spreads its UEs across (the
// SA tester hashes UEs over streams 1..N-1 per §7; commercial gNBs use
// anywhere from 2 to 64). Stream 0 (NG Setup, AMF Configuration
// Update, overload, reset) is still processed inline on the receive
// loop: those procedures are rare, must observe the association state
// synchronously, and must not be reordered against a concurrent reset.
//
// # BACKPRESSURE, NOT MEMORY
//
// Each worker owns a bounded channel. When a worker's queue is full the
// receive loop BLOCKS on enqueue — which is head-of-line blocking again,
// but only under genuine overload, and it is the correct place for it:
// the SCTP receive window then pushes back on the gNB instead of the
// AMF buffering without bound. Queue depth is exported for the
// saturation registry ("ngap-mailbox"), so that condition names itself.
package ngap

import (
	"context"
	"hash/fnv"
	"sync"
	"sync/atomic"
)

// mailboxWorkers is the number of serial workers. Keys hash onto
// workers, so two (association, stream) pairs may share one; per-key
// ordering still holds. 256 keeps collisions rare across hundreds of
// associations × a handful of streams while costing nothing idle.
const mailboxWorkers = 256

// mailboxDepth is per-worker queue capacity. Sized so a full storm on
// one stream (~a few hundred UEs' worth of NAS in flight) parks rather
// than blocks the loop; beyond it the loop blocks and SCTP flow control
// takes over.
const mailboxDepth = 512

type mailboxItem struct {
	ctx    context.Context
	conn   IncomingConn
	data   []byte
	stream int
}

// mailbox is the per-(association, stream) serial dispatch stage.
type mailbox struct {
	queues []chan mailboxItem
	wg     sync.WaitGroup
	queued atomic.Int64
	once   sync.Once
	// closeMu makes "check closed, then send" atomic against stop():
	// enqueue holds the read lock across both, stop takes the write
	// lock before closing the channels. Without it a stop landing
	// between the check and the send would panic on a closed channel.
	// No deadlock: an enqueue blocked on a full queue under RLock is
	// freed by a worker, which keeps draining until stop has the lock.
	closeMu sync.RWMutex
	closed  bool
}

func newMailbox(workers, depth int) *mailbox {
	if workers <= 0 {
		workers = mailboxWorkers
	}
	if depth <= 0 {
		depth = mailboxDepth
	}
	m := &mailbox{queues: make([]chan mailboxItem, workers)}
	for i := range m.queues {
		m.queues[i] = make(chan mailboxItem, depth)
	}
	return m
}

// start launches one goroutine per worker; each drains its queue
// serially through fn.
func (m *mailbox) start(fn func(mailboxItem)) {
	for i := range m.queues {
		q := m.queues[i]
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			for it := range q {
				// Decrement AFTER the handler: Depth then means "parked
				// or in progress", which is the honest queue length for
				// the saturation gauge and lets a drainer wait on zero.
				fn(it)
				m.queued.Add(-1)
			}
		}()
	}
}

// key hashes an (association, stream) pair onto a worker. RemoteAddr
// is stable for the life of the association and unique per gNB
// endpoint; combined with the stream it is the TS 38.412 §7 ordering
// unit.
func (m *mailbox) key(conn IncomingConn, stream int) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(conn.RemoteAddr()))
	_, _ = h.Write([]byte{byte(stream >> 8), byte(stream)})
	return int(h.Sum32() % uint32(len(m.queues)))
}

// enqueue parks one PDU on its worker. Blocks when that worker's queue
// is full (see BACKPRESSURE above) or returns false once the mailbox is
// closed so the caller can fall back to inline handling during drain.
func (m *mailbox) enqueue(it mailboxItem) bool {
	m.closeMu.RLock()
	defer m.closeMu.RUnlock()
	if m.closed {
		return false
	}
	m.queued.Add(1)
	select {
	case m.queues[m.key(it.conn, it.stream)] <- it:
		return true
	case <-it.ctx.Done():
		m.queued.Add(-1)
		return false
	}
}

// Depth is the number of UE-associated PDUs parked or in progress
// across all workers — the saturation gauge.
func (m *mailbox) Depth() int { return int(m.queued.Load()) }

// stop closes the queues and waits for the workers to drain what they
// hold. Items enqueued after stop are refused (enqueue returns false).
func (m *mailbox) stop() {
	m.once.Do(func() {
		m.closeMu.Lock()
		m.closed = true
		for _, q := range m.queues {
			close(q)
		}
		m.closeMu.Unlock()
		m.wg.Wait()
	})
}
