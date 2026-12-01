// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

type fakeLister struct {
	recs []state.ListedRecord
	err  error
}

func (f *fakeLister) ListRecords(context.Context, string, string) ([]state.ListedRecord, error) {
	return f.recs, f.err
}

func rec(t *testing.T, id string, u UECtx) state.ListedRecord {
	t.Helper()
	b, err := json.Marshal(u)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return state.ListedRecord{RecordID: id, Body: b}
}

type armed struct {
	key      string
	timerID  string
	deadline time.Time
	ev       fsm.Event
}

func collectArms(out *[]armed) ArmAt {
	return func(key, id string, deadline time.Time, ev fsm.Event) bool {
		*out = append(*out, armed{key, id, deadline, ev})
		return true
	}
}

// THE CORE CLAIM: the deadline is a function of state the AMF already
// persists, so it can be rebuilt exactly rather than stored.
func TestRederiveComputesTheMobileReachableDeadline(t *testing.T) {
	idle := time.Now().Add(-10 * time.Minute).UTC()
	l := &fakeLister{recs: []state.ListedRecord{
		rec(t, "ue-00000000000000000042", UECtx{
			State: UEStateRegistered, CMIdle: true, CMIdleSince: idle,
		}),
	}}

	var got []armed
	n, err := RederiveReachability(context.Background(), l, collectArms(&got))
	if err != nil {
		t.Fatalf("Rederive: %v", err)
	}
	if n != 1 || len(got) != 1 {
		t.Fatalf("armed n=%d got=%d, want 1", n, len(got))
	}
	if got[0].timerID != TimerMobileReachable {
		t.Fatalf("timer = %q, want %q", got[0].timerID, TimerMobileReachable)
	}
	if want := idle.Add(timers.MobileReachable); !got[0].deadline.Equal(want) {
		t.Fatalf("deadline = %v, want CMIdleSince+MobileReachable = %v", got[0].deadline, want)
	}
	if got[0].ev.Type != EventMobileReachableExpired {
		t.Fatalf("event = %d, want EventMobileReachableExpired", got[0].ev.Type)
	}
	// The entity key must be the UDSF record ID, which is what the AMF
	// arms by — anything else and the rebuilt timer fires against a
	// context that does not exist.
	if got[0].key != "ue-00000000000000000042" {
		t.Fatalf("entity key = %q, want the record ID", got[0].key)
	}
}

// Once the mobile reachable timer has expired the UE is in the implicit
// de-registration phase. Both phases are REGISTERED + CM-IDLE, so
// without MRExpiredAt a recovery would restart the reachability clock
// for a UE already counting down to de-registration.
func TestRederiveDistinguishesTheImplicitDeregPhase(t *testing.T) {
	mrExp := time.Now().Add(-3 * time.Minute).UTC()
	l := &fakeLister{recs: []state.ListedRecord{
		rec(t, "ue-1", UECtx{
			State: UEStateRegistered, CMIdle: true,
			CMIdleSince: mrExp.Add(-timers.MobileReachable),
			MRExpiredAt: mrExp,
		}),
	}}
	var got []armed
	if _, err := RederiveReachability(context.Background(), l, collectArms(&got)); err != nil {
		t.Fatalf("Rederive: %v", err)
	}
	if len(got) != 1 || got[0].timerID != TimerImplicitDereg {
		t.Fatalf("armed %+v, want a single %s", got, TimerImplicitDereg)
	}
	if want := mrExp.Add(timers.ImplicitDereg); !got[0].deadline.Equal(want) {
		t.Fatalf("deadline = %v, want MRExpiredAt+ImplicitDereg = %v", got[0].deadline, want)
	}
}

func TestRederiveSkipsUEsThatNeedNoSupervision(t *testing.T) {
	cases := map[string]UECtx{
		"connected":      {State: UEStateRegistered, CMIdle: false, CMIdleSince: time.Now()},
		"not registered": {State: UEStateAuthPending, CMIdle: true, CMIdleSince: time.Now()},
		"rejected":       {State: UEStateRegistrationRejected, CMIdle: true, CMIdleSince: time.Now()},
		// A context written before CMIdleSince existed. Inventing an
		// anchor would either de-register early or supervise forever;
		// the next NAS release re-arms it properly.
		"idle with no anchor": {State: UEStateRegistered, CMIdle: true},
	}
	for name, u := range cases {
		l := &fakeLister{recs: []state.ListedRecord{rec(t, "ue-1", u)}}
		var got []armed
		n, err := RederiveReachability(context.Background(), l, collectArms(&got))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n != 0 || len(got) != 0 {
			t.Errorf("%s: armed %d timers, want 0", name, n)
		}
	}
}

// A UE that went idle longer ago than the timer must come out ALREADY
// due, not be silently reset — the wheel then fires it (paced), which
// is what makes a recovery after a long outage converge.
func TestRederiveYieldsAPastDueDeadlineForALongOutage(t *testing.T) {
	idle := time.Now().Add(-2 * timers.MobileReachable).UTC()
	l := &fakeLister{recs: []state.ListedRecord{
		rec(t, "ue-1", UECtx{State: UEStateRegistered, CMIdle: true, CMIdleSince: idle}),
	}}
	var got []armed
	if _, err := RederiveReachability(context.Background(), l, collectArms(&got)); err != nil {
		t.Fatalf("Rederive: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("armed %d, want 1", len(got))
	}
	if !got[0].deadline.Before(time.Now()) {
		t.Fatalf("deadline %v is in the future — the outage silently extended the timer", got[0].deadline)
	}
}

// Ownership is the arm function's answer, not the walk's. A rejected
// arm is not counted and not an error.
func TestRederiveRespectsOwnership(t *testing.T) {
	l := &fakeLister{recs: []state.ListedRecord{
		rec(t, "ue-1", UECtx{State: UEStateRegistered, CMIdle: true, CMIdleSince: time.Now()}),
		rec(t, "ue-2", UECtx{State: UEStateRegistered, CMIdle: true, CMIdleSince: time.Now()}),
	}}
	n, err := RederiveReachability(context.Background(), l,
		func(key string, _ string, _ time.Time, _ fsm.Event) bool { return key == "ue-2" })
	if err != nil {
		t.Fatalf("Rederive: %v", err)
	}
	if n != 1 {
		t.Fatalf("counted %d armed, want only the owned one", n)
	}
}

// One malformed record must not cost every other UE its supervision.
func TestRederiveSkipsMalformedRecords(t *testing.T) {
	l := &fakeLister{recs: []state.ListedRecord{
		{RecordID: "ue-bad", Body: []byte("{not json")},
		rec(t, "ue-ok", UECtx{State: UEStateRegistered, CMIdle: true, CMIdleSince: time.Now()}),
	}}
	var got []armed
	n, err := RederiveReachability(context.Background(), l, collectArms(&got))
	if err != nil {
		t.Fatalf("Rederive: %v", err)
	}
	if n != 1 || got[0].key != "ue-ok" {
		t.Fatalf("armed %+v, want just ue-ok", got)
	}
}

func TestRederivePropagatesAListFailure(t *testing.T) {
	l := &fakeLister{err: errors.New("udsf down")}
	if _, err := RederiveReachability(context.Background(), l, collectArms(new([]armed))); err == nil {
		t.Fatal("a failed listing was reported as a successful recovery")
	}
}

func TestOnlyTheReachabilityPairIsDerived(t *testing.T) {
	derived := []string{TimerMobileReachable, TimerImplicitDereg}
	for _, id := range derived {
		if !IsDerivedTimer(id) {
			t.Errorf("%s should be derived", id)
		}
	}
	// Everything else is a per-procedure timer with no other record to
	// rebuild it from, so it must stay durable.
	for _, id := range []string{
		TimerT3560, TimerT3550, TimerT3513, TimerT3570,
		TimerT3565, TimerT3555, TimerT3522, TimerTHandoverPrep,
	} {
		if IsDerivedTimer(id) {
			t.Errorf("%s must NOT be derived — nothing else records its deadline", id)
		}
	}
}
