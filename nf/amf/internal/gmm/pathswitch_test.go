// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pathswitch_test.go — pure-handler unit tests for the Xn path-switch
// FSM transition (TS 38.413 §8.4.4, TS 23.502 §4.9.1.2). Same split
// as handover_test.go: the fsm.Handler is a pure (State, Event) →
// Action function, so the serving-gNB switch, the {NH, NCC} advance
// and the MT-handling stops are asserted directly without UDSF/etcd.
package gmm

import (
	"bytes"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

const psNewGnb = "ddeeff00"

func pathSwitchEvent() fsm.Event {
	return fsm.Event{
		Type: internalEventPathSwitch,
		Data: map[string]any{
			"targetGnbIdHex": psNewGnb,
			"newRanUeNgapId": int64(9001),
		},
	}
}

// TestPathSwitch_SwitchesServingGnbAndAdvancesNH — the handler flips
// the UECtx to the new gNB / RAN-UE-NGAP-ID and advances the {NH,
// NCC} chain exactly as the N2 handover does (TS 33.501 §6.9.2.3.3 /
// §A.10 — the same nextNHChain), replying the fresh pair for the
// PATH SWITCH REQUEST ACKNOWLEDGE Security Context IE.
func TestPathSwitch_SwitchesServingGnbAndAdvancesNH(t *testing.T) {
	d := timerTestDispatcher()
	u := hoRegisteredUE()
	u.AllowedNssaiJSON = `{"allowedNssaiList":[]}`

	wantNCC, wantNH, err := nextNHChain(u)
	if err != nil {
		t.Fatalf("nextNHChain: %v", err)
	}

	act := d.handle(u, pathSwitchEvent())
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.GNBGlobalIDHex != psNewGnb {
		t.Fatalf("GNBGlobalIDHex=%q, want %q", next.GNBGlobalIDHex, psNewGnb)
	}
	if next.RANUENGAPID != 9001 {
		t.Fatalf("RANUENGAPID=%d, want 9001", next.RANUENGAPID)
	}
	if next.NCC != wantNCC || !bytes.Equal(next.NH, wantNH) {
		t.Fatalf("persisted chain {NCC=%d NH=%x}, want {%d %x}", next.NCC, next.NH, wantNCC, wantNH)
	}
	pr, ok := act.Reply.(psSwitchReply)
	if !ok {
		t.Fatalf("Reply is %T, want psSwitchReply", act.Reply)
	}
	if pr.ncc != wantNCC || !bytes.Equal(pr.nh, wantNH) {
		t.Fatalf("reply chain {NCC=%d NH=%x}, want {%d %x}", pr.ncc, pr.nh, wantNCC, wantNH)
	}
	if pr.allowedJSON != u.AllowedNssaiJSON {
		t.Fatalf("reply allowedJSON=%q", pr.allowedJSON)
	}
}

// TestPathSwitch_StopsMTHandling — "the AMF shall deactivate MT
// communication handling if already activated" (TS 38.413 §8.4.4.2):
// an in-flight paging / CM-IDLE supervision is stopped by the switch,
// mirroring the integrity-checked-uplink stops.
func TestPathSwitch_StopsMTHandling(t *testing.T) {
	d := timerTestDispatcher()
	u := hoRegisteredUE()
	u.CMIdle = true
	u.PagingPending = true
	u.PagingRetransmits = 2

	act := d.handle(u, pathSwitchEvent())
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.CMIdle || next.PagingPending || next.PagingRetransmits != 0 {
		t.Fatalf("MT handling not stopped: %+v", next)
	}
	for _, id := range []string{TimerT3513, TimerMobileReachable, TimerImplicitDereg} {
		op := findTimer(act.Timers, id)
		if op == nil || !op.Cancel {
			t.Errorf("%s not cancelled: %+v", id, act.Timers)
		}
	}
}

// TestPathSwitch_StaleDuringHandover — a path switch racing an
// in-flight N2 handover no-ops (the two procedures are mutually
// exclusive per UE; only one mobility procedure owns the context).
func TestPathSwitch_StaleDuringHandover(t *testing.T) {
	d := timerTestDispatcher()
	u := hoRegisteredUE()
	u.HandoverPhase = HOPhasePreparing

	act := d.handle(u, pathSwitchEvent())
	if act.Next != nil || act.Reply != nil {
		t.Fatalf("expected no-op, got %+v", act)
	}
}

// TestPathSwitch_StaleWrongState — only a REGISTERED UE can be
// path-switched; anything else is a stale trigger.
func TestPathSwitch_StaleWrongState(t *testing.T) {
	d := timerTestDispatcher()
	u := hoRegisteredUE()
	u.State = UEStateAuthPending

	act := d.handle(u, pathSwitchEvent())
	if act.Next != nil || act.Reply != nil {
		t.Fatalf("expected no-op, got %+v", act)
	}
}
