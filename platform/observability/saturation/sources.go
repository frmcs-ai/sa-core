// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// sources.go — the reusable Source implementations. Every NF's
// saturation comes from some combination of these four shapes:
// outbound connection pools, in-flight concurrency, work queues, and
// the goroutine ceiling.
package saturation

import (
	"net/http"
	"net/http/httptrace"
	"runtime"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------
// HTTP connection pool
// ---------------------------------------------------------------------

// PoolSource measures an outbound HTTP client's connection pool — the
// failure mode that took down the AMF at the 10,000-UE rung.
//
// It reports two different things, and the second is the important one:
//
//   - Used/Capacity: requests in flight against a socket ceiling.
//     Meaningful only on HTTP/1.1, where one connection carries one
//     request. SBI is h2c now, so NewSBITransport passes limit 0 and
//     this half reports "unbounded" -- a socket count is not the
//     concurrency bound once requests multiplex.
//   - Queued: requests currently BLOCKED waiting to acquire a
//     connection, measured with httptrace between GetConn and GotConn.
//     This rises the moment the pool starts to bind, while utilisation
//     still looks fine, and it is the signal that would have named the
//     AMF's UDSF client immediately instead of after a day of bisecting.
//
// Wrap the client's Transport with Instrument and register the source.
type PoolSource struct {
	name  string
	limit int64

	inFlight atomic.Int64
	waiting  atomic.Int64

	// waitNanos is a rolling total of connection-acquire wait; exposed
	// as a derived rate so a dashboard can show "seconds spent waiting
	// per second", which is queue-time in the queueing-theory sense.
	waitNanos atomic.Int64
	acquires  atomic.Int64
	idleHits  atomic.Int64
}

// NewPoolSource returns a source for a client pool of the given size.
// limit is a socket ceiling; pass 0 when there is none — including
// every h2c caller, where the ceiling is h2 streams rather than
// connections. The source then reports queueing only, which is honest:
// a pool with no socket bound has no utilisation to report, it just
// fails differently (ephemeral port exhaustion, or a stream limit).
func NewPoolSource(name string, limit int) *PoolSource {
	return &PoolSource{name: name, limit: int64(limit)}
}

func (p *PoolSource) Name() string { return p.name }

func (p *PoolSource) Sample() Sample {
	return Sample{
		Used:     float64(p.inFlight.Load()),
		Capacity: float64(p.limit),
		Queued:   float64(p.waiting.Load()),
		Unit:     "requests",
	}
}

// WaitSeconds returns cumulative connection-acquire wait. Monotonic;
// take a rate over it.
func (p *PoolSource) WaitSeconds() float64 {
	return float64(p.waitNanos.Load()) / float64(time.Second)
}

// Acquires and IdleHits give the pool's hit rate: a collapsing ratio of
// IdleHits/Acquires means connections are being made per request rather
// than reused, which is the shape of the original defect.
func (p *PoolSource) Acquires() int64 { return p.acquires.Load() }
func (p *PoolSource) IdleHits() int64 { return p.idleHits.Load() }

// Instrument wraps a RoundTripper so this source observes it. Pass the
// transport the client will actually use; the returned value replaces
// it. nil rt means http.DefaultTransport.
func (p *PoolSource) Instrument(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = http.DefaultTransport
	}
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		p.inFlight.Add(1)
		defer p.inFlight.Add(-1)

		var start time.Time
		trace := &httptrace.ClientTrace{
			GetConn: func(string) {
				start = time.Now()
				p.waiting.Add(1)
			},
			GotConn: func(info httptrace.GotConnInfo) {
				p.waiting.Add(-1)
				p.acquires.Add(1)
				if info.Reused {
					p.idleHits.Add(1)
				}
				if !start.IsZero() {
					p.waitNanos.Add(int64(time.Since(start)))
				}
			},
		}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
		return rt.RoundTrip(req)
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// ---------------------------------------------------------------------
// In-flight concurrency
// ---------------------------------------------------------------------

// ConcurrencySource tracks work in progress against a ceiling — an
// admission semaphore, a worker pool, a bounded dispatcher.
type ConcurrencySource struct {
	name    string
	limit   int64
	unit    string
	current atomic.Int64
	waiting atomic.Int64
	peak    atomic.Int64
}

// NewConcurrencySource returns a source with the given ceiling. A limit
// of 0 means unbounded: it reports depth without claiming utilisation.
func NewConcurrencySource(name, unit string, limit int) *ConcurrencySource {
	return &ConcurrencySource{name: name, unit: unit, limit: int64(limit)}
}

func (c *ConcurrencySource) Name() string { return c.name }

func (c *ConcurrencySource) Sample() Sample {
	return Sample{
		Used:     float64(c.current.Load()),
		Capacity: float64(c.limit),
		Queued:   float64(c.waiting.Load()),
		Unit:     c.unit,
	}
}

// Begin marks one unit of work started; the returned func ends it.
// Safe to call from any goroutine.
func (c *ConcurrencySource) Begin() func() {
	n := c.current.Add(1)
	for {
		peak := c.peak.Load()
		if n <= peak || c.peak.CompareAndSwap(peak, n) {
			break
		}
	}
	var done atomic.Bool
	return func() {
		// Guard double-release: a deferred end that also runs on a
		// retry path would otherwise drive the gauge negative and make
		// the NF look permanently idle.
		if done.CompareAndSwap(false, true) {
			c.current.Add(-1)
		}
	}
}

// Wait brackets time spent blocked before Begin.
func (c *ConcurrencySource) Wait() func() {
	c.waiting.Add(1)
	var done atomic.Bool
	return func() {
		if done.CompareAndSwap(false, true) {
			c.waiting.Add(-1)
		}
	}
}

// Peak returns the high-water mark since start — the number that tells
// you whether a limit was ever approached, which an instantaneous gauge
// scraped every 15s will routinely miss.
func (c *ConcurrencySource) Peak() int64 { return c.peak.Load() }

// ---------------------------------------------------------------------
// Queue depth
// ---------------------------------------------------------------------

// NewQueueSource reports a bounded work queue. depth is called on every
// sample, so pass something cheap — len(ch) is ideal.
func NewQueueSource(name string, depth func() int, capacity int) Source {
	return SourceFunc{
		SourceName: name,
		Fn: func() Sample {
			d := float64(depth())
			return Sample{
				Used: d, Capacity: float64(capacity),
				// For a queue, depth IS the queued work. Reporting it
				// in both fields is intentional: utilisation answers
				// "how full", Queued answers "how much is waiting",
				// and for a queue those are the same measurement.
				Queued: d, Unit: "items",
			}
		},
	}
}

// ---------------------------------------------------------------------
// Goroutines
// ---------------------------------------------------------------------

// NewGoroutineSource reports goroutine count against a ceiling.
//
// This matters more in a 5G core than it looks. Go's runtime caps OS
// threads at 10,000, and any blocking syscall (a raw SCTP read, a cgo
// call into the DPDK fast path) parks a thread for its duration. An NF
// that holds one goroutine per gNB association or per UE and blocks in
// syscalls will hit that ceiling and die with a runtime panic that
// names no cause. A ceiling here converts that into a gauge.
func NewGoroutineSource(limit int) Source {
	return SourceFunc{
		SourceName: "goroutines",
		Fn: func() Sample {
			return Sample{
				Used:     float64(runtime.NumGoroutine()),
				Capacity: float64(limit),
				Unit:     "goroutines",
			}
		},
	}
}

// ---------------------------------------------------------------------
// Latency against an objective
// ---------------------------------------------------------------------

// LatencySource expresses "how close is service time to its objective"
// as a utilisation, so it sits on the same 0..1 scale as everything
// else and can bind the NF score.
//
// Latency is a saturation signal precisely because it degrades before
// any resource gauge pins: queueing shows up in the tail first. The
// tracker keeps a bounded ring of recent samples and reports a high
// quantile against the SLO, so 1.0 means "p99 is exactly at budget".
type LatencySource struct {
	name     string
	slo      time.Duration
	quantile float64

	ring atomicRing
	unit string
}

// NewLatencySource returns a latency-vs-SLO source. window is how many
// recent observations to keep (256 is plenty and keeps Sample cheap).
func NewLatencySource(name string, slo time.Duration, quantile float64, window int) *LatencySource {
	if window <= 0 {
		window = 256
	}
	if quantile <= 0 || quantile >= 1 {
		quantile = 0.99
	}
	return &LatencySource{
		name: name, slo: slo, quantile: quantile,
		ring: newAtomicRing(window), unit: "seconds",
	}
}

func (l *LatencySource) Name() string { return l.name }

// Observe records one service time.
func (l *LatencySource) Observe(d time.Duration) { l.ring.push(int64(d)) }

// ObserveSince is the common call shape: defer l.ObserveSince(time.Now()).
func (l *LatencySource) ObserveSince(start time.Time) { l.Observe(time.Since(start)) }

func (l *LatencySource) Sample() Sample {
	q := time.Duration(l.ring.quantile(l.quantile))
	return Sample{
		Used:     q.Seconds(),
		Capacity: l.slo.Seconds(),
		Unit:     l.unit,
	}
}

// Quantile returns the current tail latency.
func (l *LatencySource) Quantile() time.Duration { return time.Duration(l.ring.quantile(l.quantile)) }
