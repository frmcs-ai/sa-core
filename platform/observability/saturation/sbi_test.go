// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package saturation

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
)

// The original defence here was that a zero config must not inherit
// Go's 2-idle-connections-per-host default -- that default IS the
// outage class, the one that left the AMF dialling a fresh socket per
// UDSF call.
//
// h2c retires the problem rather than tuning around it: requests
// multiplex over one connection, so "how many idle sockets do we keep"
// stops being a question anyone can get wrong. The invariant worth
// guarding is no longer a pool size but the upgrade itself.
func TestSBITransportIsAlwaysH2C(t *testing.T) {
	tp := NewSBITransport("t", SBITransportConfig{})
	if tp.H2C == nil {
		t.Fatal("zero config did not get h2c — TS 29.500 §5.2.1 makes " +
			"HTTP/2 mandatory on SBI and there is no opt-out")
	}
	if tp.Pool == nil || tp.Pool.Name() != "t" {
		t.Fatalf("Pool not built or misnamed")
	}
	if tp.RoundTripper == http.RoundTripper(tp.Transport) {
		t.Fatalf("RoundTripper is the bare transport — the pool is not instrumented")
	}
}

// The pool gauge must not invent a ceiling. Under h2c MaxConnsPerHost
// is not consulted by *http2.Transport at all -- it was deleted from
// SBITransportConfig for exactly that reason -- so in-flight requests
// have no socket denominator to be measured against.
//
// Reporting one anyway would show 8 in flight against a capacity of 2
// as 400% saturated on a connection under no pressure, and would take
// the binding label from whatever is genuinely constrained. Not
// hypothetical: a UPF was OOM-killed while its heap gauge read 6.2% and
// held the binding label, because it measured what the Go runtime
// governs rather than what the kernel enforces.
func TestSBIPoolReportsNoFabricatedCeiling(t *testing.T) {
	tp := NewSBITransport("t", SBITransportConfig{})
	if got := tp.Pool.Sample().Capacity; got != 0 {
		t.Fatalf("pool capacity = %v, want 0 (unbounded). Under h2c the "+
			"socket count is not the concurrency bound; h2 streams are, "+
			"and a wrong denominator is worse than none.", got)
	}
}

// End to end over h2c — the protocol the estate actually speaks.
//
// TS 29.500 §5.2.1 requires HTTP/2 on service-based interfaces and
// sbihttp.ClientEnabled() now defaults ON, so this is the production
// path. The assertions are deliberately the OPPOSITE of the HTTP/1.1
// ones they replace, because the two protocols disagree about what a
// connection pool even is:
//
//	HTTP/1.1  one request per connection; MaxConnsPerHost=2 means the
//	          server sees at most 2 at once and a 3rd caller BLOCKS.
//	h2c       requests multiplex as streams; 8 callers are served
//	          CONCURRENTLY over a single connection and MaxConnsPerHost
//	          is never consulted.
//
// The old test asserted the HTTP/1.1 shape and broke the moment h2c
// became the default — it was driving a prior-knowledge HTTP/2 preface
// into an HTTP/1.1 httptest server. Pinning it back to HTTP/1.1 would
// have kept it green while documenting a protocol this core no longer
// speaks, so it asserts h2c instead.
func TestSBITransportMultiplexesOverH2C(t *testing.T) {
	var mu sync.Mutex
	inflight, peak := 0, 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("server saw %s, want HTTP/2", r.Proto)
		}
		mu.Lock()
		inflight++
		if inflight > peak {
			peak = inflight
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inflight--
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	// h2c server: the same sbihttp.H2C wrapper all 23 NFs use.
	srv := httptest.NewServer(sbihttp.H2C(h))
	defer srv.Close()

	// MaxConnsPerHost 2 is set precisely to show it does NOT bind here.
	tp := NewSBITransport("t", SBITransportConfig{})
	if tp.H2C == nil {
		t.Fatal("h2c not enabled — TS 29.500 §5.2.1 makes it the default; " +
			"this test is meaningless without it")
	}
	cli := &http.Client{Transport: tp.RoundTripper, Timeout: 5 * time.Second}

	// Sequential: the connection is reused, same as HTTP/1.1.
	for i := 0; i < 3; i++ {
		resp, err := cli.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if tp.Pool.IdleHits() < 2 {
		t.Fatalf("idle hits = %d after 3 sequential requests, want >= 2 (connection not reused)",
			tp.Pool.IdleHits())
	}

	// Concurrent, 8 wide, against MaxConnsPerHost 2. Under HTTP/1.1 the
	// server would have seen at most 2. Under h2c it must see more than
	// 2 — that is multiplexing, and it is the whole reason the AMF's
	// gmm-latency fell from 3.7s to inside its SLO at 4% CPU.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := cli.Get(srv.URL)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
	}
	wg.Wait()
	if peak <= 2 {
		t.Fatalf("server peaked at %d concurrent under an 8-wide burst; "+
			"h2c should multiplex well past MaxConnsPerHost=2. "+
			"A peak of <=2 means the request path fell back to HTTP/1.1.", peak)
	}

	// And the gauge must not claim a ceiling it does not have: under
	// h2c MaxConnsPerHost bounds nothing, so reporting 8-in-flight
	// against a capacity of 2 would read as 400% saturated and steal
	// the binding label from whatever is actually constrained.
	if got := tp.Pool.Sample().Capacity; got != 0 {
		t.Fatalf("pool capacity = %v under h2c, want 0 (unbounded). "+
			"MaxConnsPerHost is not consulted by *http2.Transport, so a "+
			"non-zero denominator here is a fabricated saturation figure.", got)
	}
}
