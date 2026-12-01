// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// sbi.go — one constructor for every outbound SBI client transport, so
// the pooling lesson is applied by construction rather than
// rediscovered NF by NF.
//
// # WHY THIS EXISTS
//
// The AMF's UDSF client bound the whole 10K rung with Go's default
// http.Transport (MaxIdleConnsPerHost = 2, plaintext http:// so
// ForceAttemptHTTP2 is inert). It was fixed in platform/state. Then the
// 10k-cp rung's PDU-establishment path plateaued at ~52/s with every
// SMF idle at ~30 millicores — latency-bound serialisation, no CPU
// signal — and an inspection found the SMF's four SBI clients (Namf,
// Nudm, Npcf, Nchf) each carrying the same default transport. That is
// the shape of a per-NF copy-paste defect: the fix must be a shared
// constructor, or the next NF repeats it.
//
// # WHAT IT GIVES YOU
//
//   - an h2c transport, unconditionally (TS 29.500 §5.2.1). This is
//     what actually retires the defect above: under HTTP/2 requests
//     multiplex over one connection, so "how many idle sockets do we
//     keep" stops being a question a per-NF copy-paste can get wrong.
//     The socket-pool tunables that used to live here are GONE --
//     *http2.Transport keeps its own pool and never consulted them, so
//     they were dead configuration that looked load-bearing.
//   - a PoolSource already wrapped around it, so the client's in-flight
//     and QUEUED request counts appear in the NF's saturation registry.
//     Queued is the signal that matters; there is no socket-count
//     denominator under h2c and the source reports none rather than
//     fabricating one.
//
// Usage:
//
//	tp := saturation.NewSBITransport("smf-namf", saturation.SBITransportConfig{
//	    DialTimeout: cfg.DialTimeout, IdleConnTimeout: cfg.IdleConnTimeout,
//	})
//	httpCli := &http.Client{Timeout: cfg.RequestTimeout, Transport: tp.RoundTripper}
//	reg.Add(tp.Pool)               // in the NF's saturation registry
//	defer tp.CloseIdleConnections()            // on Stop
package saturation

import (
	"net"
	"net/http"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
)

// SBITransportConfig is the tunable subset. Zero values take the
// defaults documented on each field — NOT Go's defaults.
//
// # THE HTTP/1.1 POOL KNOBS ARE GONE
//
// This struct used to carry MaxIdleConnsPerHost, MaxIdleConns,
// MaxConnsPerHost and KeepAlive. Every one of them is consulted only by
// *http.Transport's own connection pool, and SBI no longer uses it:
// h2c is unconditional (TS 29.500 §5.2.1), RegisterProtocol hands the
// whole http:// scheme to *http2.Transport, and that transport keeps a
// separate pool it never shares those settings with.
//
// They were therefore dead configuration that LOOKED load-bearing —
// tunable, documented, asserted by tests, and incapable of affecting a
// single request. Keeping them would invite someone to tune a pool that
// does not exist while the real bound (h2 streams) went untouched.
// Deleting them makes that mistake impossible rather than merely
// documented.
type SBITransportConfig struct {
	DialTimeout time.Duration // 0 => 3s
	// IdleConnTimeout is routed to the h2 transport, which has its own
	// field of that name. It is the one pool setting with a meaning
	// under HTTP/2.
	IdleConnTimeout time.Duration // 0 => 90s
}

// SBITransport is a pooled, instrumented outbound transport.
type SBITransport struct {
	// Transport is the real *http.Transport — keep it for
	// CloseIdleConnections on Stop; the saturation wrapper does not
	// forward that method (the state client learned this the hard
	// way: casting the wrapped RoundTripper to *http.Transport fails
	// and idle connections were never closed).
	Transport *http.Transport
	// RoundTripper is what goes into http.Client.Transport.
	RoundTripper http.RoundTripper
	// Pool is the saturation source; add it to the NF's Registry.
	Pool *PoolSource
	// H2C is non-nil when the client half of h2c applied. Its idle
	// connections are NOT reached by Transport.CloseIdleConnections,
	// which is why SBITransport has a CloseIdleConnections of its own.
	H2C *sbihttp.ClientTransport
}

// CloseIdleConnections releases every pooled connection this transport
// holds, HTTP/1.1 and h2c alike. Prefer it over
// tp.Transport.CloseIdleConnections(), which only reaches the former.
func (t *SBITransport) CloseIdleConnections() {
	if t == nil {
		return
	}
	if t.Transport != nil {
		t.Transport.CloseIdleConnections()
	}
	t.H2C.CloseIdleConnections()
}

// NewSBITransport builds the transport. name is the saturation source
// name, conventionally "<nf>-<service>" e.g. "smf-namf".
func NewSBITransport(name string, c SBITransportConfig) *SBITransport {
	if c.DialTimeout <= 0 {
		c.DialTimeout = config.OperatorDuration("SATURATION_SBI_DIAL_TIMEOUT")
	}
	if c.IdleConnTimeout <= 0 {
		c.IdleConnTimeout = config.OperatorDuration("SATURATION_SBI_IDLE_CONN_TIMEOUT")
	}
	// The *http.Transport survives only as the carrier RegisterProtocol
	// needs and as the https:// path; its pool never serves an SBI
	// request, so it is deliberately left at Go's defaults rather than
	// tuned to values that cannot apply.
	tp := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   c.DialTimeout,
			KeepAlive: config.OperatorDuration("SATURATION_SBI_KEEPALIVE"),
		}).DialContext,
		IdleConnTimeout: c.IdleConnTimeout,
		// Harmless on http://; upgrades https:// origins.
		ForceAttemptHTTP2: true,
	}
	// h2c, when enabled, is registered ON tp rather than replacing it,
	// so the INSTRUMENTATION below still applies — requests go through
	// tp.RoundTrip, which dispatches to the h2 transport, and the
	// httptrace hooks fire either way.
	//
	// The POOL SETTINGS above do not. RegisterProtocol hands the whole
	// http:// scheme to *http2.Transport, which keeps its own
	// connection pool and never consults MaxConnsPerHost,
	// MaxIdleConnsPerHost or IdleConnTimeout. Under h2c those four
	// lines are dead configuration.
	h2c := sbihttp.UpgradeTransport(tp, c.DialTimeout, c.IdleConnTimeout)

	// SBI concurrency has no socket ceiling under h2c: requests multiplex
	// over one connection, the stream limit comes from the server's
	// SETTINGS, and with StrictMaxConcurrentStreams off the transport
	// opens another connection rather than blocking. So the pool source
	// reports capacity 0 — "unbounded" — which it already documents as
	// the honest answer for a pool with no utilisation to report. Used
	// and Queued stay meaningful: they count REQUESTS, not sockets.
	//
	// This does leave SBI without a concurrency ceiling. The honest
	// bound is h2 streams, and measuring it needs a counter x/net does
	// not export; a wrong denominator would be worse than none — it
	// would take the binding label from whatever is actually
	// constrained, which is exactly how a UPF was OOM-killed while its
	// heap gauge read 6.2% and "ok".
	pool := NewPoolSource(name, 0)
	return &SBITransport{
		Transport:    tp,
		RoundTripper: pool.Instrument(tp),
		Pool:         pool,
		H2C:          h2c,
	}
}
