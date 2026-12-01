// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package sbihttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TS 29.500 §5.2.1 REQUIRES HTTP/2 on service-based interfaces, so
// there is no switch to turn it off.
//
// This test has now asserted three different things, which is the
// history worth keeping:
//
//	1. h2c is OFF unless opted in   -- correct while the servers were
//	   still being rolled out, because prior-knowledge h2c has no
//	   negotiation and a client must not speak it to a server that
//	   cannot.
//	2. h2c is ON unless opted out   -- correct once all 23 servers were
//	   wrapped, but it left MMT_SBI_H2C=false as a single environment
//	   variable that could make the estate non-compliant AND slow.
//	3. h2c is unconditional         -- here. The escape hatch had no
//	   legitimate user: all ten SBI clients are 3GPP interfaces whose
//	   peers are equally bound by §5.2.1.
//
// What the hatch would have cost, measured: on HTTP/1.1 the AMF->SMF
// path showed 157 requests in flight against 8,780 BLOCKED acquiring a
// connection, gmm-latency 3.7s against a 250ms SLO, at 4% CPU.
func TestH2CHasNoOffSwitch(t *testing.T) {
	// The env var is gone. If it comes back, it must not be able to
	// disable the mandatory protocol -- so assert on BEHAVIOUR: a
	// transport upgraded with any environment at all must speak HTTP/2.
	for _, v := range []string{"", "0", "false", "FALSE", "nonsense"} {
		t.Setenv("MMT_SBI_H2C", v)

		srv := httptest.NewServer(H2C(echoProto()))
		tp := &http.Transport{}
		if got := UpgradeTransport(tp, time.Second, 90*time.Second); got == nil {
			srv.Close()
			t.Fatalf("MMT_SBI_H2C=%q made UpgradeTransport inert — "+
				"the off switch is back and the estate can be configured "+
				"into non-compliance with TS 29.500 §5.2.1", v)
		}
		cli := &http.Client{Transport: tp, Timeout: 5 * time.Second}
		resp, err := cli.Get(srv.URL)
		if err != nil {
			srv.Close()
			t.Fatalf("MMT_SBI_H2C=%q: GET: %v", v, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		srv.Close()
		if string(body) != "HTTP/2.0" {
			t.Fatalf("MMT_SBI_H2C=%q: server saw %q, want HTTP/2.0", v, body)
		}
	}
}

// UpgradeTransport must route IdleConnTimeout to the h2 transport. The
// *http.Transport's own field is never consulted once RegisterProtocol
// hands the scheme to *http2.Transport, so a caller's setting would
// otherwise be silently dropped -- dead configuration that looks live.
func TestUpgradeTransportRoutesIdleConnTimeoutToH2(t *testing.T) {
	tp := &http.Transport{}
	ct := UpgradeTransport(tp, time.Second, 42*time.Second)
	if ct == nil || ct.H2 == nil {
		t.Fatal("UpgradeTransport returned no h2 transport")
	}
	if got := ct.H2.IdleConnTimeout; got != 42*time.Second {
		t.Fatalf("h2 IdleConnTimeout = %v, want 42s — the caller's pool "+
			"setting is being dropped on the floor", got)
	}
}

// The two halves have only ever been tested apart. This is the one that
// matters: the server wrapper this release enables everywhere, talking
// to the client transport the next release turns on.
func TestUpgradedClientSpeaksHTTP2ToAnH2CServer(t *testing.T) {
	// h2c is unconditional; nothing to enable.
	srv := httptest.NewServer(H2C(echoProto()))
	defer srv.Close()

	tp := &http.Transport{}
	h2c := UpgradeTransport(tp, time.Second, 90*time.Second)
	if h2c == nil {
		t.Fatal("UpgradeTransport returned nil while enabled")
	}
	defer h2c.CloseIdleConnections()

	cli := &http.Client{Transport: tp, Timeout: 5 * time.Second}
	resp, err := cli.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET over h2c: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "HTTP/2.0" {
		t.Fatalf("handler saw %q — the plain http:// scheme did not route "+
			"through the registered h2c protocol", body)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("response ProtoMajor = %d, want 2", resp.ProtoMajor)
	}
}

// POST is the shape SBI actually uses, and a request body is where a
// half-working alt-protocol registration shows up.
func TestUpgradedClientCarriesRequestBodies(t *testing.T) {
	srv := httptest.NewServer(H2C(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
		})))
	defer srv.Close()

	tp := &http.Transport{}
	h2c := UpgradeTransport(tp, time.Second, 90*time.Second)
	defer h2c.CloseIdleConnections()
	cli := &http.Client{Transport: tp, Timeout: 5 * time.Second}

	const payload = `{"supi":"imsi-001010000000001"}`
	resp, err := cli.Post(srv.URL, "application/json", io.NopCloser(
		stringReader(payload)))
	if err != nil {
		t.Fatalf("POST over h2c: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, _ := io.ReadAll(resp.Body)
	if string(got) != payload {
		t.Fatalf("echoed %q, want %q", got, payload)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("response ProtoMajor = %d, want 2", resp.ProtoMajor)
	}
}

// CloseIdleConnections must tolerate the disabled case, because the
// call sites invoke it unconditionally on Stop.
func TestCloseIdleConnectionsOnNilIsSafe(t *testing.T) {
	var c *ClientTransport
	c.CloseIdleConnections()
	(&ClientTransport{}).CloseIdleConnections()
}

func stringReader(s string) io.Reader { return &strReader{s: s} }

type strReader struct {
	s string
	i int
}

func (r *strReader) Read(p []byte) (int, error) {
	if r.i >= len(r.s) {
		return 0, io.EOF
	}
	n := copy(p, r.s[r.i:])
	r.i += n
	return n, nil
}
