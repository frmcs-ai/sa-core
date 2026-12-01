// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pending_test.go — page-then-send for network-initiated procedures
// (TS 24.501 §5.4.4.1): pure-handler queue/dedup/drain/expiry
// transitions plus the full rig-level chain — CM-IDLE GUTI
// reallocation → queued + paged → Service Request → CUC sent through
// the ordinary dispatch entry.
package gmm

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// --- pure handlers ---

func idleRegisteredUE() *UECtx {
	u := registeredUE()
	u.CMIdle = true
	return u
}

// TestProcQueued_QueuesForIdleUE — the queue event on a REGISTERED,
// CM-IDLE UE persists the procedure and replies with the paging
// identity.
func TestProcQueued_QueuesForIdleUE(t *testing.T) {
	d := timerTestDispatcher()
	u := idleRegisteredUE()
	act := d.handle(u, fsm.Event{
		Type: internalEventProcQueued,
		Data: map[string]any{"proc": PendingProc{Type: PendingProcMTDereg, Rereg: true, Cause: 9}},
	})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if len(next.PendingProcs) != 1 || next.PendingProcs[0].Type != PendingProcMTDereg ||
		!next.PendingProcs[0].Rereg || next.PendingProcs[0].Cause != 9 {
		t.Fatalf("queue = %+v", next.PendingProcs)
	}
	qr, ok := act.Reply.(queueReply)
	if !ok || !qr.queued || qr.duplicate {
		t.Fatalf("reply = %+v", act.Reply)
	}
	if qr.gnbGlobalIDHex != u.GNBGlobalIDHex || len(qr.fiveGTMSI) != 4 {
		t.Fatalf("paging identity missing from reply: %+v", qr)
	}
}

// TestProcQueued_OnePerType — a second procedure of the same type is
// refused (bounded queue).
func TestProcQueued_OnePerType(t *testing.T) {
	d := timerTestDispatcher()
	u := idleRegisteredUE()
	u.PendingProcs = []PendingProc{{Type: PendingProcGUTIRealloc}}
	act := d.handle(u, fsm.Event{
		Type: internalEventProcQueued,
		Data: map[string]any{"proc": PendingProc{Type: PendingProcGUTIRealloc}},
	})
	if act.Next != nil {
		t.Fatalf("duplicate queued anyway")
	}
	qr, ok := act.Reply.(queueReply)
	if !ok || !qr.duplicate {
		t.Fatalf("reply = %+v, want duplicate", act.Reply)
	}
}

// TestProcQueued_ConnectedUEAnswersNotQueued — a UE that raced back
// to CM-CONNECTED is not queued; the caller runs the procedure
// directly.
func TestProcQueued_ConnectedUEAnswersNotQueued(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{
		Type: internalEventProcQueued,
		Data: map[string]any{"proc": PendingProc{Type: PendingProcGUTIRealloc}},
	})
	if act.Next != nil {
		t.Fatalf("CM-CONNECTED UE queued")
	}
	qr, ok := act.Reply.(queueReply)
	if !ok || qr.queued || qr.duplicate {
		t.Fatalf("reply = %+v, want not-queued", act.Reply)
	}
}

// TestProcsDrained_PopsAtomically — the drain pops the whole queue
// (persisted empty) and hands the procedures + SUPI to the caller.
func TestProcsDrained_PopsAtomically(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.PendingProcs = []PendingProc{
		{Type: PendingProcGUTIRealloc},
		{Type: PendingProcMTDereg, Rereg: true},
	}
	act := d.handle(u, fsm.Event{Type: internalEventProcsDrained})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if len(next.PendingProcs) != 0 {
		t.Fatalf("queue not cleared: %+v", next.PendingProcs)
	}
	dr, ok := act.Reply.(drainReply)
	if !ok || len(dr.procs) != 2 || dr.supi != u.SUPI {
		t.Fatalf("drain reply = %+v", act.Reply)
	}
}

// TestMobileReachableExpiry_ClearsPendingQueue — an unreachable UE
// (mobile reachable timer expiry, TS 24.501 §5.3.7) keeps nothing
// queued.
func TestMobileReachableExpiry_ClearsPendingQueue(t *testing.T) {
	d := timerTestDispatcher()
	u := idleRegisteredUE()
	u.PendingProcs = []PendingProc{{Type: PendingProcGUTIRealloc}}
	act := d.handle(u, fsm.Event{Type: EventMobileReachableExpired})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if len(next.PendingProcs) != 0 {
		t.Fatalf("queue survived the mobile reachable expiry: %+v", next.PendingProcs)
	}
}

// --- rig-level chain ---

// fakeRigPager records PageIdleUE calls (implements Pager).
type fakeRigPager struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeRigPager) PageIdleUE(_ context.Context, gnbGlobalIDHex string, _ []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, gnbGlobalIDHex)
	return 1, nil
}

// TestPageThenSend_GUTIReallocation_FullChain — the handler-level
// composition: a CM-IDLE UE's GUTI reallocation answers
// ErrProcedureQueued and pages; the UE's SERVICE REQUEST flags the
// drain; RunPendingProcedures then runs the reallocation through the
// ordinary dispatch entry — the CUC reaches the (fake) downlink and
// T3555 state persists.
func TestPageThenSend_GUTIReallocation_FullChain(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	dl := &fakeDownlink{}
	pg := &fakeRigPager{}
	r.d.SetDownlinkSender(dl)
	r.d.SetPager(pg)

	u := securedRegisteredUE(t)
	u.CMIdle = true
	r.seedUE(t, u)
	if err := WriteSUPIIndex(ctx, r.st, u.SUPI, UEIndex{
		AMFUENGAPID: u.AMFUENGAPID, RANUENGAPID: u.RANUENGAPID,
	}); err != nil {
		t.Fatalf("seed SUPI index: %v", err)
	}

	// 1. CM-IDLE → queued + paged (the admin surface maps this to 202).
	err := r.d.DispatchGUTIReallocationOrQueue(ctx, u.SUPI)
	if !errors.Is(err, ErrProcedureQueued) {
		t.Fatalf("err = %v, want ErrProcedureQueued", err)
	}
	if len(pg.calls) != 1 || pg.calls[0] != u.GNBGlobalIDHex {
		t.Fatalf("paging calls = %v", pg.calls)
	}
	if len(dl.sent) != 0 {
		t.Fatalf("CUC sent while CM-IDLE")
	}
	mid := r.loadUE(t, u.AMFUENGAPID)
	if len(mid.PendingProcs) != 1 || mid.PendingProcs[0].Type != PendingProcGUTIRealloc {
		t.Fatalf("queue = %+v", mid.PendingProcs)
	}
	if !mid.PagingPending {
		t.Fatalf("T3513 supervision not armed after the page")
	}

	// A second queue attempt of the same type is refused.
	if err := r.d.DispatchGUTIReallocationOrQueue(ctx, u.SUPI); !errors.Is(err, ErrProcedureAlreadyQueued) {
		t.Fatalf("duplicate queue err = %v, want ErrProcedureAlreadyQueued", err)
	}

	// 2. The UE answers the page with a SERVICE REQUEST.
	sec := securityCtxFromUE(mid)
	srPDU := wrapUplinkForTest(t, sec, SHTIntegrityCiphered, plainServiceRequest(u.GUTITMSI))
	out, err := r.d.DispatchServiceRequest(ctx, u.AMFUENGAPID, u.RANUENGAPID, srPDU)
	if err != nil {
		t.Fatalf("DispatchServiceRequest: %v", err)
	}
	if !out.DrainPending {
		t.Fatalf("outcome does not flag the pending drain: %+v", out)
	}

	// 3. The NGAP layer drains after the Service Accept send.
	r.d.RunPendingProcedures(ctx, u.AMFUENGAPID)

	if len(dl.sent) != 1 {
		t.Fatalf("downlink sends after drain = %d, want 1 (the CUC)", len(dl.sent))
	}
	final := r.loadUE(t, u.AMFUENGAPID)
	if len(final.PendingProcs) != 0 {
		t.Fatalf("queue not drained: %+v", final.PendingProcs)
	}
	if !final.CUCPending || len(final.PendingGUTITMSI) != 4 {
		t.Fatalf("GUTI reallocation did not run: cucPending=%v pendingTmsi=%x",
			final.CUCPending, final.PendingGUTITMSI)
	}
	if final.CMIdle {
		t.Fatalf("UE still CM-IDLE after the Service Request")
	}
}

// TestPageThenSend_MTDereg_QueuedParamsSurvive — the de-registration
// parameters (rereg + cause) ride the queue and reach the ordinary
// dispatch entry at drain time.
func TestPageThenSend_MTDereg_QueuedParamsSurvive(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	dl := &fakeDownlink{}
	pg := &fakeRigPager{}
	r.d.SetDownlinkSender(dl)
	r.d.SetPager(pg)

	u := securedRegisteredUE(t)
	u.CMIdle = true
	r.seedUE(t, u)
	if err := WriteSUPIIndex(ctx, r.st, u.SUPI, UEIndex{
		AMFUENGAPID: u.AMFUENGAPID, RANUENGAPID: u.RANUENGAPID,
	}); err != nil {
		t.Fatalf("seed SUPI index: %v", err)
	}

	if err := r.d.DispatchNetworkDeregistrationOrQueue(ctx, u.SUPI, true, 11); !errors.Is(err, ErrProcedureQueued) {
		t.Fatalf("err = %v, want ErrProcedureQueued", err)
	}

	mid := r.loadUE(t, u.AMFUENGAPID)
	sec := securityCtxFromUE(mid)
	srPDU := wrapUplinkForTest(t, sec, SHTIntegrityCiphered, plainServiceRequest(u.GUTITMSI))
	out, err := r.d.DispatchServiceRequest(ctx, u.AMFUENGAPID, u.RANUENGAPID, srPDU)
	if err != nil || !out.DrainPending {
		t.Fatalf("service request: err=%v out=%+v", err, out)
	}
	r.d.RunPendingProcedures(ctx, u.AMFUENGAPID)

	if len(dl.sent) != 1 {
		t.Fatalf("downlink sends = %d, want 1 (the MT DEREGISTRATION REQUEST)", len(dl.sent))
	}
	final := r.loadUE(t, u.AMFUENGAPID)
	if !final.MTDeregPending {
		t.Fatalf("MT de-registration did not run after drain")
	}
	// The retx plain pins the queued parameters: re-registration
	// required (bit 3) + access 3GPP (bits 2..1) and cause IE 0x58=11.
	wantPlain := mustNAS(buildMTDeregistrationRequest(true, 11))
	if string(final.MTDeregRetxPlain) != string(wantPlain) {
		t.Fatalf("MT dereg plain = % x, want % x", final.MTDeregRetxPlain, wantPlain)
	}
}

// TestOrQueue_ConnectedUEPassesThrough — a CM-CONNECTED UE never
// touches the queue: the OrQueue wrappers behave exactly like the
// legacy entries (byte-identical path).
func TestOrQueue_ConnectedUEPassesThrough(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	dl := &fakeDownlink{}
	r.d.SetDownlinkSender(dl)

	u := securedRegisteredUE(t)
	r.seedUE(t, u)
	if err := WriteSUPIIndex(ctx, r.st, u.SUPI, UEIndex{
		AMFUENGAPID: u.AMFUENGAPID, RANUENGAPID: u.RANUENGAPID,
	}); err != nil {
		t.Fatalf("seed SUPI index: %v", err)
	}

	if err := r.d.DispatchGUTIReallocationOrQueue(ctx, u.SUPI); err != nil {
		t.Fatalf("connected-UE reallocation: %v", err)
	}
	if len(dl.sent) != 1 {
		t.Fatalf("CUC sends = %d, want 1", len(dl.sent))
	}
	final := r.loadUE(t, u.AMFUENGAPID)
	if len(final.PendingProcs) != 0 {
		t.Fatalf("connected UE grew a queue: %+v", final.PendingProcs)
	}
}
