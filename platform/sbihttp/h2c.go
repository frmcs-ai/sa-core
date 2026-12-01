// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package sbihttp carries the SBI's transport decisions — currently one
// decision, which is that the SBI speaks HTTP/2.
//
// # WHY THE SBI WAS ON HTTP/1.1, AND WHY THAT IS A SCALING PROBLEM
//
// TS 29.500 §5.2.1 requires HTTP/2 for service-based interfaces. This
// core did not have it anywhere: the servers were plain net/http, the
// advertised endpoints are cleartext http://, and the shared client
// transport's ForceAttemptHTTP2 only ever upgrades https:// origins —
// so it was inert and nothing said so.
//
// The scaling consequence is the interesting half. Under HTTP/1.1 a
// connection carries ONE request at a time, so concurrency is socket
// count. That is the actual reason the shared transport had to raise
// MaxIdleConnsPerHost to 512: the pool is not a cache, it is the
// concurrency budget. Every AMF and SMF pod in a region holds its own
// pool toward the UDSF, so sockets, file descriptors and per-connection
// kernel buffers grow with pods × concurrency rather than with pods.
//
// HTTP/2 multiplexes on the order of 100–250 concurrent streams per
// connection. The same offered load then costs one or two sockets per
// peer instead of hundreds, and per-connection head-of-line blocking
// stops being the normal case.
//
// # WHY h2c AND NOT TLS (YET)
//
// The right long-term answer is TLS with ALPN: it satisfies TS 33.501
// as well, and ALPN negotiates h2-vs-http/1.1 per connection so there
// is no flag day at all. That needs certificate issuance, rotation and
// a trust story, which is a larger piece of work than this.
//
// h2c gets the transport property now. It is deliberately the SERVER
// half that is unconditional: Server accepts HTTP/1.1 and HTTP/2 on the
// same listener, so turning it on changes nothing until a client
// chooses to speak h2. The CLIENT half is opt-in
// (SBITransportConfig.H2C) precisely because prior-knowledge h2c would
// fail against a server that has not been upgraded yet — so the roll-out
// order is servers everywhere first, clients second, and the code makes
// that order the only one available.
package sbihttp

import (
	"net/http"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// MaxConcurrentStreams is how many requests one HTTP/2 connection may
// carry at once.
//
// The whole point of moving off HTTP/1.1 is that this number replaces
// the socket count, so it is set well above Go's default of 250: at
// 500M a single AMF pod's UDSF traffic is a few hundred concurrent
// requests at peak, and a limit below that would silently reintroduce
// the queueing the change exists to remove.
const MaxConcurrentStreams = 1000

// H2C wraps an SBI handler so its listener serves HTTP/2 cleartext as
// well as HTTP/1.1.
//
// Both, not either: the h2c handler dispatches on the connection
// preface, so an unupgraded HTTP/1.1 peer keeps working unchanged. That
// is what makes enabling this safe to do everywhere in one release.
func H2C(h http.Handler) http.Handler {
	if h == nil {
		return nil
	}
	return h2c.NewHandler(h, &http2.Server{
		MaxConcurrentStreams: MaxConcurrentStreams,
		// Leave IdleTimeout unset: SBI connections are long-lived by
		// design and the point of multiplexing is that holding one open
		// is cheap. Idle reaping belongs to the client's pool, which
		// already has IdleConnTimeout.
	})
}
