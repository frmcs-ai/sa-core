// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package sbihttp

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"golang.org/x/net/http2"
)

// # HTTP/2 IS NOT CONFIGURABLE HERE, AND THAT IS THE POINT
//
// TS 29.500 §5.2.1 REQUIRES HTTP/2 on service-based interfaces. There
// is no conformant deployment of this core that speaks HTTP/1.1 on SBI,
// so there is no switch to speak it.
//
// This was opt-in, then on-by-default-with-an-escape-hatch, and is now
// simply unconditional -- matching the server half, which never had a
// switch. Each step removed a way for the estate to be non-compliant by
// configuration.
//
// # WHAT THE ESCAPE HATCH WOULD HAVE COST
//
// Left on HTTP/1.1 the AMF->SMF path ran one request per connection, so
// concurrency was socket count. At 400 PDU establishments/s the AMF
// needed ~1,440 concurrent sockets against 512 idle, so most requests
// dialled fresh: nsmf-pool showed 157 in flight against 8,780 BLOCKED
// acquiring a connection, gmm-latency sat at 3.7s against a 250ms SLO,
// and the AMF was at 4% CPU throughout. It read as a capacity problem
// and was a protocol problem -- the kind of failure that costs days,
// reachable by setting one environment variable.
//
// Every SBI server in this repo is wrapped in H2C (23 of 23, gated by
// TestEverySBIServerSpeaksH2C), and every SBI client is one of ten
// 3GPP interfaces (Nausf, Nsmf, Nudm, Nchf, Namf, Npcf, Nudr) whose
// peers are equally bound by §5.2.1. Nothing in the tree needs HTTP/1.1.
//
// THE TRADE: prior-knowledge h2c has no negotiation and no fallback, so
// a peer that genuinely cannot speak HTTP/2 is now unreachable without
// a code change rather than a config change. That is deliberate. A
// non-conformant peer is an interop finding that should be visible, not
// something an operator quietly works around by making our core
// non-conformant too.

// UpgradeTransport makes t carry http:// requests over HTTP/2
// cleartext, and returns the HTTP/2 transport so the caller can close
// its idle connections on shutdown. It returns nil — changing
// nothing — when h2c is not enabled or t is nil.
//
// The mechanism is RegisterProtocol rather than replacing the
// transport, so every caller keeps its *http.Transport: the pool
// settings, the saturation instrumentation and the CloseIdleConnections
// call sites all stay exactly as they are, and turning the flag off
// returns the estate to the HTTP/1.1 path with no other difference.
//
// One consequence to know about: net/http's CloseIdleConnections does
// NOT reach a registered alternate protocol, which is why this returns
// the http2.Transport instead of hiding it. A caller that ignores the
// return value will leak idle h2 connections until process exit.
func UpgradeTransport(t *http.Transport, dialTimeout, idleConnTimeout time.Duration) *ClientTransport {
	if t == nil {
		return nil
	}
	if dialTimeout <= 0 {
		dialTimeout = config.OperatorDuration("SBI_HTTP_DEFAULT_DIAL_TIMEOUT")
	}
	h2 := &http2.Transport{
		// AllowHTTP is what permits the http:// scheme at all; without
		// it the transport insists on TLS and every request fails.
		AllowHTTP: true,
		// With AllowHTTP the transport still routes dialling through
		// DialTLSContext, so this is where the plaintext socket is
		// actually opened. The *tls.Config is ignored on purpose.
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: dialTimeout, KeepAlive: config.OperatorDuration("SBI_HTTP_KEEPALIVE")}
			return d.DialContext(ctx, network, addr)
		},
		// A dead peer on a multiplexed connection takes every in-flight
		// stream with it, so detecting one matters more here than it did
		// when a stall cost a single request.
		ReadIdleTimeout: config.OperatorDuration("SBI_HTTP2_READ_IDLE_TIMEOUT"),
		PingTimeout:     config.OperatorDuration("SBI_HTTP2_PING_TIMEOUT"),
		// The h2 transport keeps its OWN connection pool and never
		// consults the *http.Transport's IdleConnTimeout, so a caller's
		// setting has to be routed here or it silently does nothing.
		IdleConnTimeout: idleConnTimeout,
	}
	t.RegisterProtocol("http", h2)
	return &ClientTransport{H2: h2}
}

// ClientTransport is the handle returned by UpgradeTransport.
type ClientTransport struct {
	H2 *http2.Transport
}

// CloseIdleConnections closes the h2c pool. Safe on a nil receiver, so
// callers can write tp.h2c.CloseIdleConnections() without first
// checking whether the upgrade applied.
func (c *ClientTransport) CloseIdleConnections() {
	if c == nil || c.H2 == nil {
		return
	}
	c.H2.CloseIdleConnections()
}
