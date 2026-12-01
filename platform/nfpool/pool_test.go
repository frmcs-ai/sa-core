// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nfpool

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
)

func inst(id string, prio, cap int) Instance {
	return Instance{ID: id, Scheme: "http", Host: id + ":8080", Priority: prio, Capacity: cap}
}

func poolOf(t *testing.T, in ...Instance) *Pool {
	t.Helper()
	p, err := New(Config{
		Target:   "SMF",
		Discover: func(context.Context) ([]Instance, error) { return in, nil },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := p.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	return p
}

// THE REGRESSION THIS PACKAGE EXISTS FOR.
//
// On a 150,000-session rung, 8 SMF replicas were reached by 3. Under
// h2c one connection carries every request, so a consumer pinned to one
// producer and an L4 ClusterIP had nothing left to balance.
//
// Selection must reach EVERY instance of an evenly-weighted fleet.
func TestEveryInstanceIsReached(t *testing.T) {
	var in []Instance
	for _, id := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		in = append(in, inst(id, 0, 0))
	}
	p := poolOf(t, in...)

	hits := map[string]int{}
	for i := 0; i < 800; i++ {
		hits[p.Select().ID]++
	}
	if len(hits) != 8 {
		t.Fatalf("reached %d of 8 instances: %v\n"+
			"  This is the exact shape of the defect: 8 SMF replicas, 3 reached,\n"+
			"  98.8%% of the work on those 3 while 5 sat at ~15 CPU-seconds.",
			len(hits), hits)
	}
	for id, n := range hits {
		if n < 90 || n > 110 {
			t.Errorf("instance %s took %d of 800 (want ~100) — distribution is skewed", id, n)
		}
	}
}

// TS 29.510 §6.1.6.2.2: priority is a TIER and LOWER wins. A standby
// ranked below the active set must receive NOTHING while the better
// tier is up — not a weighted fraction.
func TestPriorityIsATierAndLowerWins(t *testing.T) {
	p := poolOf(t,
		inst("active-1", 10, 0),
		inst("active-2", 10, 0),
		inst("standby", 200, 0),
	)
	hits := map[string]int{}
	for i := 0; i < 300; i++ {
		hits[p.Select().ID]++
	}
	if hits["standby"] != 0 {
		t.Fatalf("standby (priority 200) took %d requests while priority-10 "+
			"instances were available; priority is a tier, not a weight", hits["standby"])
	}
	if hits["active-1"] == 0 || hits["active-2"] == 0 {
		t.Fatalf("active tier not shared: %v", hits)
	}
}

// An omitted priority must not beat an explicit one. Defaulting the
// field to 0 would make every profile that does not set it the most
// preferred instance in the fleet.
func TestOmittedPriorityDoesNotOutrankAnExplicitOne(t *testing.T) {
	explicit := inst("explicit", 100, 0)
	omitted := Instance{ID: "omitted", Scheme: "http", Host: "omitted:8080",
		Priority: defaultPriority}
	p := poolOf(t, explicit, omitted)

	hits := map[string]int{}
	for i := 0; i < 100; i++ {
		hits[p.Select().ID]++
	}
	if hits["omitted"] != 0 {
		t.Fatalf("instance with no priority took %d requests over an explicit "+
			"priority 100; unset must not mean most-preferred", hits["omitted"])
	}
}

// TS 29.510 §6.1.6.2.2: capacity is "a weight relative to other NF
// instances of the same type", higher preferred, within a tier.
func TestCapacityWeightsTheTier(t *testing.T) {
	p := poolOf(t, inst("big", 0, 30), inst("small", 0, 10))
	hits := map[string]int{}
	const n = 4000
	for i := 0; i < n; i++ {
		hits[p.Select().ID]++
	}
	ratio := float64(hits["big"]) / float64(hits["small"])
	if ratio < 2.7 || ratio > 3.3 {
		t.Fatalf("capacity 30 vs 10 produced a %.2f:1 split (want ~3:1): %v", ratio, hits)
	}
}

// A weighted ring must INTERLEAVE. AAABBB is weighted on average and
// still delivers three consecutive requests to one producer, which
// under a bursty arrival pattern reproduces the concentration.
func TestWeightedRingInterleaves(t *testing.T) {
	p := poolOf(t, inst("big", 0, 3), inst("small", 0, 1))
	var seq []string
	for i := 0; i < 8; i++ {
		seq = append(seq, p.Select().ID)
	}
	worst := 0
	run := 0
	for i, id := range seq {
		if i > 0 && id == seq[i-1] {
			run++
		} else {
			run = 1
		}
		if run > worst {
			worst = run
		}
	}
	if worst > 3 {
		t.Fatalf("ring delivered %d consecutive requests to one instance: %v", worst, seq)
	}
}

// TS 29.510 §6.1.6.2.2: an NF that misses its heartBeatTimer becomes
// SUSPENDED then DEREGISTERED. Selecting one sends live traffic at a
// producer the NRF has already judged unfit.
func TestNonRegisteredInstancesAreNotSelected(t *testing.T) {
	good := inst("good", 0, 0)
	good.Status = StatusRegistered
	susp := inst("suspended", 0, 0)
	susp.Status = "SUSPENDED"
	dereg := inst("deregistered", 0, 0)
	dereg.Status = "DEREGISTERED"

	p := poolOf(t, good, susp, dereg)
	for i := 0; i < 50; i++ {
		if got := p.Select().ID; got != "good" {
			t.Fatalf("selected %q — only REGISTERED instances are selectable "+
				"(TS 29.510 §6.1.6.2.2)", got)
		}
	}
	if _, disc := p.Stats(); disc != 1 {
		t.Fatalf("discovered=%d, want 1 selectable of 3 profiles", disc)
	}
}

// An empty nfStatus must NOT be excluded: a DiscoverFunc that already
// filtered, or an NRF that omits the field, would otherwise yield an
// empty pool -- a worse failure than the one the filter prevents.
func TestEmptyStatusIsTreatedAsRegistered(t *testing.T) {
	p := poolOf(t, inst("no-status", 0, 0))
	if p.Select() == nil {
		t.Fatal("instance with an empty nfStatus was excluded; empty must " +
			"mean REGISTERED or a filtered DiscoverFunc empties the pool")
	}
}

// A failed sweep must KEEP the previous set. Dropping every producer
// because one NRF call timed out turns an NRF blip into a total outage
// of this consumer -- strictly worse than a slightly stale set.
func TestFailedDiscoveryKeepsThePreviousSet(t *testing.T) {
	var fail bool
	var mu sync.Mutex
	p, err := New(Config{
		Target: "SMF",
		Discover: func(context.Context) ([]Instance, error) {
			mu.Lock()
			defer mu.Unlock()
			if fail {
				return nil, errors.New("nrf unreachable")
			}
			return []Instance{inst("a", 0, 0), inst("b", 0, 0)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	fail = true
	mu.Unlock()
	if err := p.Refresh(context.Background()); err == nil {
		t.Fatal("Refresh reported success on a failed sweep")
	}
	if p.Select() == nil {
		t.Fatal("pool went empty after a failed sweep — an NRF blip must not " +
			"take the consumer down with it")
	}
}

// An empty SearchResult is also not a reason to stop serving.
func TestEmptyDiscoveryKeepsThePreviousSet(t *testing.T) {
	var empty bool
	var mu sync.Mutex
	p, err := New(Config{
		Target: "SMF",
		Discover: func(context.Context) ([]Instance, error) {
			mu.Lock()
			defer mu.Unlock()
			if empty {
				return nil, nil
			}
			return []Instance{inst("a", 0, 0)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Refresh(context.Background())
	mu.Lock()
	empty = true
	mu.Unlock()
	_ = p.Refresh(context.Background())
	if p.Select() == nil {
		t.Fatal("pool went empty on an empty SearchResult")
	}
}

// Stats is the gauge whose absence let the concentration run unseen.
func TestStatsReportsUsedAgainstDiscovered(t *testing.T) {
	p := poolOf(t, inst("a", 0, 0), inst("b", 0, 0), inst("c", 0, 0))
	if used, disc := p.Stats(); used != 0 || disc != 3 {
		t.Fatalf("before any select: used=%d discovered=%d, want 0/3", used, disc)
	}
	p.Select()
	used, disc := p.Stats()
	if disc != 3 {
		t.Fatalf("discovered=%d, want 3", disc)
	}
	if used != 1 {
		t.Fatalf("used=%d after one select, want 1 — this is the number that "+
			"would have read 3-of-8 on the rung", used)
	}
	// Window resets, so a fleet that stops being reached shows it.
	if used, _ := p.Stats(); used != 0 {
		t.Fatalf("used=%d after a read, want the window to reset", used)
	}
}

// ---------------------------------------------------------------------
// The balancer
// ---------------------------------------------------------------------

// End to end over h2c against real servers: the consumer must hold a
// connection to EACH producer and spread requests over them. This is
// the whole fix, exercised on the protocol the estate speaks.
func TestBalanceSpreadsOverH2CProducers(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	var srvs []*httptest.Server
	var in []Instance
	for _, name := range []string{"p1", "p2", "p3"} {
		n := name
		s := httptest.NewServer(sbihttp.H2C(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("%s saw %s, want HTTP/2", n, r.Proto)
				}
				mu.Lock()
				hits[n]++
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			})))
		srvs = append(srvs, s)
		in = append(in, Instance{ID: n, Scheme: "http",
			Host: s.Listener.Addr().String(), Priority: 0})
	}
	defer func() {
		for _, s := range srvs {
			s.Close()
		}
	}()

	p := poolOf(t, in...)
	base := &http.Transport{}
	defer base.CloseIdleConnections()
	ct := sbihttp.UpgradeTransport(base, 2*time.Second, 30*time.Second)
	defer ct.CloseIdleConnections()

	cli := &http.Client{Transport: Balance(p, base), Timeout: 5 * time.Second}
	// Address the ClusterIP-equivalent: one authority for every call,
	// exactly as the SBI clients do today.
	for i := 0; i < 60; i++ {
		resp, err := cli.Get("http://smf.mmt-5gc.svc.cluster.local:8080/x")
		if err != nil {
			t.Fatalf("GET %d: %v", i, err)
		}
		_ = resp.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 3 {
		t.Fatalf("reached %d of 3 producers over h2c: %v\n"+
			"  One authority for every request is what pinned 8 SMF pods to 3.", len(hits), hits)
	}
	for n, c := range hits {
		if c < 15 || c > 25 {
			t.Errorf("producer %s took %d of 60 (want ~20)", n, c)
		}
	}
}

// Before discovery answers, Model-B routing fails closed; it must not send
// the operation to the URL that happened to be used to construct it.
func TestBalanceRejectsUntilDiscoveryAnswers(t *testing.T) {
	var reached bool
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		}))
	defer srv.Close()

	p, err := New(Config{
		Target:   "SMF",
		Discover: func(context.Context) ([]Instance, error) { return nil, errors.New("nrf down") },
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Refresh(context.Background())

	cli := &http.Client{Transport: Balance(p, http.DefaultTransport), Timeout: 5 * time.Second}
	if _, err := cli.Get(srv.URL + "/x"); err == nil {
		t.Fatal("GET succeeded without a discovered SMF instance")
	}
	if reached {
		t.Fatal("request reached the statically addressed endpoint")
	}
}

// RoundTrip must not mutate the request it was handed (net/http
// contract). A caller reusing the URL would otherwise find its host
// silently rewritten to whichever producer was picked last.
func TestBalanceDoesNotMutateTheCallersRequest(t *testing.T) {
	p := poolOf(t, inst("a", 0, 0))
	req, err := http.NewRequest(http.MethodGet, "http://original:8080/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := Balance(p, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody, Request: r}, nil
	}))
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if req.URL.Host != "original:8080" {
		t.Fatalf("caller's request was mutated: host is now %q", req.URL.Host)
	}
}

// A balanced consumer must NOT report itself as saturated.
//
// The first version of this gauge reported used/discovered, which is
// healthiest at 100% -- so a perfectly balanced AMF read
// "nf-instances-smf 8/8 100.0% saturated" and would have taken the
// binding label from every real constraint in the report. Registry
// ranks sources by utilisation; a source whose best state is 100% is a
// source that lies about the whole NF.
func TestBalancedFleetIsNotReportedAsSaturated(t *testing.T) {
	var in []Instance
	for _, id := range []string{"a", "b", "c", "d"} {
		in = append(in, inst(id, 0, 0))
	}
	p := poolOf(t, in...)
	for i := 0; i < 40; i++ {
		p.Select()
	}
	s := Source(p).Sample()
	if s.Capacity <= 0 {
		t.Fatalf("capacity = %v, want the discovered count", s.Capacity)
	}
	util := s.Used / s.Capacity
	if util > 0.001 {
		t.Fatalf("a fully balanced consumer reported %.1f%% utilisation "+
			"(used=%v capacity=%v). High must mean BAD here, or this gauge "+
			"takes the binding label whenever it is healthiest.",
			util*100, s.Used, s.Capacity)
	}
}

// ...and a concentrated one must show it.
func TestIdleProducersAreReported(t *testing.T) {
	var in []Instance
	for _, id := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		in = append(in, inst(id, 0, 0))
	}
	p := poolOf(t, in...)
	// Reach exactly three, the measured pre-fix shape.
	seen := map[string]bool{}
	for len(seen) < 3 {
		seen[p.Select().ID] = true
	}
	s := Source(p).Sample()
	if s.Used != 5 {
		t.Fatalf("idle = %v, want 5 (8 discovered, 3 reached) — this is the "+
			"number that would have named the defect on the rung", s.Used)
	}
}

// A consumer that made NO calls must report nothing, not 100% idle.
//
// Caught live: during the 1M rung's registration phase the AMF does not
// call the SMF at all, so every discovered instance was "idle" and the
// source read 8/8 = 100% saturated -- naming itself the AMF's binding
// resource during a phase it takes no part in.
func TestNoTrafficReportsNoOpinion(t *testing.T) {
	p := poolOf(t, inst("a", 0, 0), inst("b", 0, 0), inst("c", 0, 0))
	s := Source(p).Sample()
	if s.Capacity != 0 {
		t.Fatalf("capacity = %v with no traffic; an unused pool must be "+
			"UNBOUNDED so it cannot take the binding label. Reporting "+
			"idle=%v/%v reads as 100%% saturated on an idle consumer.",
			s.Capacity, s.Used, s.Capacity)
	}
}
