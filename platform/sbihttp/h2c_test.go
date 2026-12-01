// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package sbihttp

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func echoProto() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	})
}

// The property that makes this safe to enable everywhere at once: the
// same listener still serves HTTP/1.1, so an unupgraded peer keeps
// working. Without it, turning h2c on would be a flag day.
func TestH2CServerStillServesHTTP11(t *testing.T) {
	srv := httptest.NewServer(H2C(echoProto()))
	defer srv.Close()

	resp, err := http.Get(srv.URL) // default transport: HTTP/1.1 cleartext
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "HTTP/1.1" {
		t.Fatalf("handler saw %q, want HTTP/1.1 — the plaintext path regressed", body)
	}
}

// And the point of the change: a prior-knowledge h2c client is served
// as HTTP/2 on that same cleartext listener.
func TestH2CServerServesHTTP2Cleartext(t *testing.T) {
	srv := httptest.NewServer(H2C(echoProto()))
	defer srv.Close()

	cli := &http.Client{Transport: h2cTransport(), Timeout: 5 * time.Second}
	resp, err := cli.Get(srv.URL)
	if err != nil {
		t.Fatalf("h2c GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "HTTP/2.0" {
		t.Fatalf("handler saw %q, want HTTP/2.0", body)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("response ProtoMajor = %d, want 2", resp.ProtoMajor)
	}
}

// THE REASON THE CHANGE EXISTS: many concurrent requests must share one
// socket. Under HTTP/1.1 concurrency was socket count; here it is stream
// count, so the test asserts the CONNECTION IS REUSED, not merely that
// the requests succeed.
func TestH2CMultiplexesConcurrentRequestsOnOneConnection(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 64)
	srv := httptest.NewServer(H2C(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			started <- struct{}{}
			<-release // hold every request open at once
			_, _ = io.WriteString(w, "ok")
		})))
	defer srv.Close()

	var dials atomic.Int32
	tp := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	cli := &http.Client{Transport: tp, Timeout: 15 * time.Second}

	const n = 20
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			resp, err := cli.Get(srv.URL)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			errs <- err
		}()
	}
	// All n must be inside the handler simultaneously — impossible on a
	// single HTTP/1.1 connection, which is the whole point.
	for i := 0; i < n; i++ {
		select {
		case <-started:
		case <-time.After(15 * time.Second):
			t.Fatalf("only %d of %d requests were in flight together", i, n)
		}
	}
	close(release)
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("request: %v", err)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("%d concurrent requests opened %d TCP connections, want 1 — "+
			"they are not multiplexing", n, got)
	}
}

func TestH2CNilHandlerIsNil(t *testing.T) {
	if H2C(nil) != nil {
		t.Fatal("H2C(nil) must stay nil rather than wrapping nothing")
	}
}

// The stream ceiling is the replacement for the socket count, so it has
// to sit above what one pod actually runs concurrently.
func TestMaxConcurrentStreamsExceedsGoDefault(t *testing.T) {
	if MaxConcurrentStreams <= 250 {
		t.Fatalf("MaxConcurrentStreams = %d - at or below Go's default, which "+
			"would reintroduce the queueing this change removes", MaxConcurrentStreams)
	}
}

func h2cTransport() *http2.Transport {
	return &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
}
