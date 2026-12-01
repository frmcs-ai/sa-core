// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	nrfm "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
)

// stubUpstream records what it was asked and answers with a fixed set.
type stubUpstream struct {
	calls    int
	gotHops  int
	profiles []nrfm.NFProfile
	validity int
	err      error
}

func (s *stubUpstream) Search(_ context.Context, _ url.Values, hops int) ([]nrfm.NFProfile, int, error) {
	s.calls++
	s.gotHops = hops
	return s.profiles, s.validity, s.err
}

func req(t *testing.T, hopHeader string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/nnrf-disc/v1/nf-instances?target-nf-type=SMF", nil)
	if hopHeader != "" {
		r.Header.Set(HopHeader, hopHeader)
	}
	return r
}

func TestForwardNoUpstreamIsANoOp(t *testing.T) {
	h := &DiscHandlers{}
	got, v, err := h.forward(req(t, ""), url.Values{})
	if err != nil || got != nil || v != 0 {
		t.Fatalf("forward with no upstream = (%v, %d, %v), want (nil, 0, nil)", got, v, err)
	}
}

// A first-hop query declares depth 1 so the parent can count.
func TestForwardDeclaresTheNextHop(t *testing.T) {
	up := &stubUpstream{profiles: []nrfm.NFProfile{{}}}
	h := &DiscHandlers{Upstream: up}
	if _, _, err := h.forward(req(t, ""), url.Values{}); err != nil {
		t.Fatalf("forward: %v", err)
	}
	if up.gotHops != 1 {
		t.Fatalf("declared hop %d on a first-hop query, want 1", up.gotHops)
	}
}

// The rule that keeps a misconfigured mesh from becoming an outage: two
// NRFs pointing at each other must terminate, not recurse.
func TestForwardStopsAtTheHopLimit(t *testing.T) {
	up := &stubUpstream{profiles: []nrfm.NFProfile{{}}}
	h := &DiscHandlers{Upstream: up, MaxHops: 2}

	if _, _, err := h.forward(req(t, "1"), url.Values{}); err != nil {
		t.Fatalf("hop 1 must still forward: %v", err)
	}
	if up.calls != 1 {
		t.Fatalf("upstream called %d times at hop 1", up.calls)
	}
	_, _, err := h.forward(req(t, "2"), url.Values{})
	if !errors.Is(err, errHopLimit) {
		t.Fatalf("hop 2 with MaxHops 2 returned %v, want errHopLimit", err)
	}
	if up.calls != 1 {
		t.Fatalf("upstream called %d times — the limit did not stop it", up.calls)
	}
}

// A peer that does not know the header must not be able to make the
// recursion unbounded; it just costs one extra hop.
func TestIncomingHopsTreatsGarbageAsZero(t *testing.T) {
	for _, v := range []string{"", "not-a-number", "-3", "  "} {
		if got := incomingHops(req(t, v)); got != 0 {
			t.Fatalf("incomingHops(%q) = %d, want 0", v, got)
		}
	}
	if got := incomingHops(req(t, " 2 ")); got != 2 {
		t.Fatalf("incomingHops(\" 2 \") = %d, want 2", got)
	}
}

// The consumer is blocked on this call: a dead parent must degrade to
// "no candidates", never to a hung discovery.
func TestForwardIsTimeBounded(t *testing.T) {
	slow := &blockingUpstream{released: make(chan struct{})}
	h := &DiscHandlers{Upstream: slow, ForwardTimeout: 30 * time.Millisecond}

	start := time.Now()
	_, _, err := h.forward(req(t, ""), url.Values{})
	elapsed := time.Since(start)
	close(slow.released)

	if err == nil {
		t.Fatal("a stalled upstream returned success")
	}
	if elapsed > time.Second {
		t.Fatalf("forward took %v — the timeout did not bound it", elapsed)
	}
}

type blockingUpstream struct{ released chan struct{} }

func (b *blockingUpstream) Search(ctx context.Context, _ url.Values, _ int) ([]nrfm.NFProfile, int, error) {
	select {
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	case <-b.released:
		return nil, 0, nil
	}
}

// A forwarded profile must not be cacheable for longer than the NRF
// that actually owns it was willing to promise.
func TestMergeValidityTakesTheShorter(t *testing.T) {
	if got := mergeValidity(60, 10); got != 10 {
		t.Fatalf("mergeValidity(60, 10) = %d, want 10", got)
	}
	if got := mergeValidity(60, 300); got != 60 {
		t.Fatalf("mergeValidity(60, 300) = %d, want 60", got)
	}
	// "Unspecified" is not "do not cache": a 0 here would put the whole
	// discovery rate straight back on this NRF.
	if got := mergeValidity(60, 0); got != 60 {
		t.Fatalf("mergeValidity(60, 0) = %d, want the local hint 60", got)
	}
	if got := mergeValidity(60, -5); got != 60 {
		t.Fatalf("mergeValidity(60, -5) = %d, want the local hint 60", got)
	}
}

// The wire shape, against a real HTTP server: the query survives and
// the hop header is set.
func TestHTTPUpstreamSendsQueryAndHop(t *testing.T) {
	var gotPath, gotHop string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotHop = r.Header.Get(HopHeader)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"validityPeriod":30,"nfInstances":[{}]}`))
	}))
	defer srv.Close()

	u := NewHTTPUpstream(srv.URL + "/")
	profiles, validity, err := u.Search(context.Background(),
		url.Values{"target-nf-type": {"SMF"}}, 1)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(profiles) != 1 {
		t.Fatalf("got %d profiles, want 1", len(profiles))
	}
	if validity != 30 {
		t.Fatalf("validity = %d, want the upstream's 30", validity)
	}
	if gotHop != "1" {
		t.Fatalf("hop header = %q, want \"1\"", gotHop)
	}
	if gotPath != "/nnrf-disc/v1/nf-instances?target-nf-type=SMF" {
		t.Fatalf("upstream path = %q", gotPath)
	}
}

// A non-200 must be an error, not an empty success — otherwise a
// misrouted upstream reads as "the region genuinely has no SMF".
func TestHTTPUpstreamTreatsNon200AsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if _, _, err := NewHTTPUpstream(srv.URL).Search(
		context.Background(), url.Values{}, 1); err == nil {
		t.Fatal("a 503 from the upstream was reported as success")
	}
}
