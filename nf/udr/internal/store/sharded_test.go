// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeShard is an in-memory Storage that records which SUPIs reached
// it, so a routing test can assert WHERE a call landed rather than only
// that it succeeded.
type fakeShard struct {
	name string
	subs map[string]AuthSubscription
	fail error
}

func newFake(name string) *fakeShard {
	return &fakeShard{name: name, subs: map[string]AuthSubscription{}}
}

func (f *fakeShard) Get(_ context.Context, supi string) (AuthSubscription, error) {
	if f.fail != nil {
		return AuthSubscription{}, f.fail
	}
	s, ok := f.subs[supi]
	if !ok {
		return AuthSubscription{}, ErrNotFound
	}
	return s, nil
}

func (f *fakeShard) Put(_ context.Context, sub AuthSubscription) error {
	if f.fail != nil {
		return f.fail
	}
	f.subs[sub.Supi] = sub
	return nil
}

func (f *fakeShard) GetAmData(context.Context, string) (AmData, error) { return AmData{}, ErrNotFound }
func (f *fakeShard) PutAmData(context.Context, string, AmData) error   { return nil }
func (f *fakeShard) GetSmfSelData(context.Context, string) (SmfSelData, error) {
	return SmfSelData{}, ErrNotFound
}
func (f *fakeShard) PutSmfSelData(context.Context, string, SmfSelData) error { return nil }
func (f *fakeShard) GetSmData(context.Context, string) ([]byte, error)       { return nil, ErrNotFound }
func (f *fakeShard) PutSmData(context.Context, string, []byte) error         { return nil }
func (f *fakeShard) GetSmPolicyData(context.Context, string) ([]byte, error) {
	return nil, ErrNotFound
}
func (f *fakeShard) PutSmPolicyData(context.Context, string, []byte) error { return nil }
func (f *fakeShard) GetAmfContext(context.Context, string) ([]byte, error) {
	return nil, ErrNotFound
}
func (f *fakeShard) PutAmfContext(context.Context, string, []byte) error { return nil }
func (f *fakeShard) DeleteAmfContext(context.Context, string) error      { return nil }
func (f *fakeShard) UpdateSequenceNumber(context.Context, string, SequenceNumber) error {
	return nil
}
func (f *fakeShard) Delete(context.Context, string) error { return nil }

func (f *fakeShard) ListSubscribers(context.Context) ([]SubscriberSummary, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	out := make([]SubscriberSummary, 0, len(f.subs))
	for supi := range f.subs {
		out = append(out, SubscriberSummary{Supi: supi})
	}
	return out, nil
}

func (f *fakeShard) ListPolicies(context.Context) ([]PolicySummary, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	return nil, nil
}

func twoShards(t *testing.T) (*Sharded, *fakeShard, *fakeShard) {
	t.Helper()
	west, east := newFake("west"), newFake("east")
	s, err := NewSharded([]Shard{
		{Lo: 1010000000, Hi: 1010999999, Region: "eu-west", Store: west},
		{Lo: 1011000000, Hi: 1011999999, Region: "eu-east", Store: east},
	})
	if err != nil {
		t.Fatalf("NewSharded: %v", err)
	}
	return s, west, east
}

func TestRoutesBySupiRange(t *testing.T) {
	s, west, east := twoShards(t)
	ctx := context.Background()

	if err := s.Put(ctx, AuthSubscription{Supi: "imsi-1010000042"}); err != nil {
		t.Fatalf("Put west: %v", err)
	}
	if err := s.Put(ctx, AuthSubscription{Supi: "imsi-1011500000"}); err != nil {
		t.Fatalf("Put east: %v", err)
	}
	if len(west.subs) != 1 || len(east.subs) != 1 {
		t.Fatalf("west=%d east=%d, want one each", len(west.subs), len(east.subs))
	}
	if _, ok := west.subs["imsi-1010000042"]; !ok {
		t.Fatal("the west SUPI did not land on the west shard")
	}
	// And a read follows the same route as the write — the property
	// that makes the whole thing correct.
	if _, err := s.Get(ctx, "imsi-1011500000"); err != nil {
		t.Fatalf("Get east: %v", err)
	}
}

// The bounds are inclusive; an off-by-one here would strand the first
// or last subscriber of every allocated block.
func TestRangeBoundsAreInclusive(t *testing.T) {
	s, west, east := twoShards(t)
	ctx := context.Background()
	for _, supi := range []string{"imsi-1010000000", "imsi-1010999999"} {
		if err := s.Put(ctx, AuthSubscription{Supi: supi}); err != nil {
			t.Fatalf("Put %s: %v", supi, err)
		}
	}
	if len(west.subs) != 2 || len(east.subs) != 0 {
		t.Fatalf("boundary SUPIs landed wrong: west=%d east=%d", len(west.subs), len(east.subs))
	}
}

// A default shard would turn a provisioning mistake into a subscriber
// that exists twice with different data. Refusing makes it visible at
// the first request.
func TestUnmappedSupiIsAnErrorNotShardZero(t *testing.T) {
	s, west, east := twoShards(t)
	ctx := context.Background()

	err := s.Put(ctx, AuthSubscription{Supi: "imsi-9990000000"})
	if !errors.Is(err, ErrNoShard) {
		t.Fatalf("out-of-range Put returned %v, want ErrNoShard", err)
	}
	if len(west.subs)+len(east.subs) != 0 {
		t.Fatal("an unmapped SUPI was written somewhere")
	}
	if !strings.Contains(err.Error(), "imsi-9990000000") {
		t.Fatalf("error does not name the SUPI: %v", err)
	}
}

// Gaps in the map are legal — an operator need not have allocated the
// whole space — and a SUPI in a gap must not fall into the next shard.
func TestGapBetweenRangesIsNotSilentlyAbsorbed(t *testing.T) {
	west, east := newFake("west"), newFake("east")
	s, err := NewSharded([]Shard{
		{Lo: 100, Hi: 199, Region: "w", Store: west},
		{Lo: 300, Hi: 399, Region: "e", Store: east},
	})
	if err != nil {
		t.Fatalf("NewSharded: %v", err)
	}
	if _, err := s.Get(context.Background(), "250"); !errors.Is(err, ErrNoShard) {
		t.Fatalf("a SUPI in the gap routed to %v, want ErrNoShard", err)
	}
}

// Overlapping ranges give one SUPI two homes: writes and reads can land
// on different backends. It must fail at startup, not diverge later.
func TestOverlappingRangesAreRefused(t *testing.T) {
	_, err := NewSharded([]Shard{
		{Lo: 100, Hi: 200, Region: "w", Store: newFake("w")},
		{Lo: 150, Hi: 250, Region: "e", Store: newFake("e")},
	})
	if err == nil {
		t.Fatal("overlapping shard ranges were accepted")
	}
	if !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("error does not say what is wrong: %v", err)
	}
}

func TestNewShardedRejectsDegenerateMaps(t *testing.T) {
	if _, err := NewSharded(nil); err == nil {
		t.Fatal("an empty shard map was accepted")
	}
	if _, err := NewSharded([]Shard{{Lo: 1, Hi: 2, Region: "w"}}); err == nil {
		t.Fatal("a shard with no backend was accepted")
	}
	if _, err := NewSharded([]Shard{
		{Lo: 9, Hi: 1, Region: "w", Store: newFake("w")},
	}); err == nil {
		t.Fatal("an inverted range was accepted")
	}
}

// Lexicographic comparison would put a shorter IMSI in the wrong range.
// The router parses to a number for exactly this reason.
func TestShortAndLongImsisCompareNumerically(t *testing.T) {
	small, big := newFake("small"), newFake("big")
	s, err := NewSharded([]Shard{
		{Lo: 1, Hi: 999999999, Region: "small", Store: small},
		{Lo: 1000000000, Hi: 9999999999, Region: "big", Store: big},
	})
	if err != nil {
		t.Fatalf("NewSharded: %v", err)
	}
	ctx := context.Background()
	// "9" sorts AFTER "1000000000" as a string but is numerically far
	// below it.
	if err := s.Put(ctx, AuthSubscription{Supi: "imsi-9"}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if len(small.subs) != 1 {
		t.Fatal("a short IMSI routed by string order, not numerically")
	}
}

func TestNonNumericSupiIsRejected(t *testing.T) {
	s, _, _ := twoShards(t)
	if _, err := s.Get(context.Background(), "nai-user@example.com"); err == nil {
		t.Fatal("a non-IMSI SUPI was routed somewhere")
	}
}

func TestListSubscribersMergesEveryShard(t *testing.T) {
	s, west, east := twoShards(t)
	ctx := context.Background()
	_ = s.Put(ctx, AuthSubscription{Supi: "imsi-1010000001"})
	_ = s.Put(ctx, AuthSubscription{Supi: "imsi-1011000001"})

	got, err := s.ListSubscribers(ctx)
	if err != nil {
		t.Fatalf("ListSubscribers: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("merged %d subscribers, want 2 (west=%d east=%d)",
			len(got), len(west.subs), len(east.subs))
	}
	if got[0].Supi > got[1].Supi {
		t.Fatalf("merged list is not sorted: %v", got)
	}
}

// The deliberate choice: a down shard must NOT produce a short list.
// An operator reading a truncated console as "those subscribers do not
// exist" is how a shard outage becomes a re-provisioning incident.
func TestListFailsRatherThanReturningAShortList(t *testing.T) {
	s, _, east := twoShards(t)
	ctx := context.Background()
	_ = s.Put(ctx, AuthSubscription{Supi: "imsi-1010000001"})
	east.fail = errors.New("connection refused")

	got, err := s.ListSubscribers(ctx)
	if err == nil {
		t.Fatalf("a down shard returned a partial list of %d", len(got))
	}
	if got != nil {
		t.Fatalf("results returned alongside an error: %v", got)
	}
	// The message has to name the failure domain, or the operator is
	// back to "some subscribers are failing".
	if !strings.Contains(err.Error(), "eu-east") {
		t.Fatalf("error does not name the region: %v", err)
	}
}
