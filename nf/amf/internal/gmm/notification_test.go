// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// notification_test.go — the notification procedure (TS 24.501
// §5.6.3) + T3565: wire pin, pure-handler arm/stop/retransmit/
// exhaust transitions (same split as timers_test.go), and the
// rig-level start/response sequencing with a fake downlink.
package gmm

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// TestNotificationBytes pins the NOTIFICATION wire image (TS 24.501
// Table 8.2.23.1.1): plain 5GMM header + message type 0x65 + Access
// type "non-3GPP access" (§9.11.2.1A bits 2..1 = 10) with the spare
// half octet zero — cross-checked against the generated NAS decoder.
func TestNotificationBytes(t *testing.T) {
	got := mustNAS(buildNotification(accessTypeNon3GPP))
	want := []byte{0x7E, 0x00, 0x65, 0x02}
	if !bytes.Equal(got, want) {
		t.Fatalf("NOTIFICATION = % x, want % x", got, want)
	}
	msg, err := gennas.DecodeNASMessage(got)
	if err != nil {
		t.Fatalf("generated decoder refused the NOTIFICATION: %v", err)
	}
	n, ok := msg.(*gennas.Notification)
	if !ok {
		t.Fatalf("decoded %T, want *gennas.Notification", msg)
	}
	if n.AccessType.Value != gennas.AccessTypeNon3gppAccess {
		t.Fatalf("access type = %d, want non-3GPP (2)", n.AccessType.Value)
	}
}

// notifyingUE returns a REGISTERED non-3GPP UE with a notification in
// flight.
func notifyingUE() *UECtx {
	u := registeredUE()
	u.NonThreeGPPAccess = true
	u.NotificationPending = true
	u.NotificationRetxPlain = mustNAS(buildNotification(accessTypeNon3GPP))
	return u
}

// TestNotificationSent_ArmsT3565 — send+arm (TS 24.501 §5.6.3.2).
func TestNotificationSent_ArmsT3565(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.NonThreeGPPAccess = true

	act := d.handle(u, fsm.Event{
		Type: internalEventNotificationSent,
		Data: map[string]any{
			"notificationRetxPlain": mustNAS(buildNotification(accessTypeNon3GPP)),
			"dlCount":               uint32(5),
		},
	})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if !next.NotificationPending || next.NotificationRetransmits != 0 {
		t.Fatalf("pending=%v retx=%d", next.NotificationPending, next.NotificationRetransmits)
	}
	if next.DLCount != 5 {
		t.Fatalf("DLCount=%d, want 5", next.DLCount)
	}
	op := findTimer(act.Timers, TimerT3565)
	if op == nil || op.Cancel {
		t.Fatalf("T3565 not armed: %+v", act.Timers)
	}
	if op.After != timers.T3565 {
		t.Fatalf("T3565 After=%v, want %v (infra/timers constant)", op.After, timers.T3565)
	}
	if op.OnFire.Type != EventT3565Expired {
		t.Fatalf("OnFire=%d, want EventT3565Expired", op.OnFire.Type)
	}
}

// TestT3565Expiry_RetransmitsAndRearms — §5.6.3.4 case a, rounds 1..4:
// re-wrapped retransmit rides the follow-up reply, counter++ and
// T3565 restarts.
func TestT3565Expiry_RetransmitsAndRearms(t *testing.T) {
	d := timerTestDispatcher()
	u := securedRegisteredUE(t)
	u.NonThreeGPPAccess = true
	u.NotificationPending = true
	u.NotificationRetxPlain = mustNAS(buildNotification(accessTypeNon3GPP))
	u.NotificationRetransmits = 2

	act := d.handle(u, fsm.Event{Type: EventT3565Expired})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.NotificationRetransmits != 3 {
		t.Fatalf("retransmits=%d, want 3", next.NotificationRetransmits)
	}
	if next.DLCount != u.DLCount+1 {
		t.Fatalf("DLCount=%d, want %d (a NAS COUNT is never reused)", next.DLCount, u.DLCount+1)
	}
	op := findTimer(act.Timers, TimerT3565)
	if op == nil || op.Cancel || op.After != timers.T3565 {
		t.Fatalf("T3565 not re-armed: %+v", act.Timers)
	}
	fu, ok := act.Reply.(timerFollowUp)
	if !ok || len(fu.sendNAS) == 0 {
		t.Fatalf("no retransmit follow-up: %+v", act.Reply)
	}
	if fu.ranUeNgapID != u.RANUENGAPID {
		t.Fatalf("follow-up RAN-UE-NGAP-ID=%d, want %d", fu.ranUeNgapID, u.RANUENGAPID)
	}
}

// TestT3565Expiry_AbortsAfterMaxRetransmits — the fifth expiry aborts
// the procedure (§5.6.3.4 case a): pending state cleared, no re-arm,
// no retransmit.
func TestT3565Expiry_AbortsAfterMaxRetransmits(t *testing.T) {
	d := timerTestDispatcher()
	u := notifyingUE()
	u.NotificationRetransmits = uint8(timers.NASMaxRetransmit)

	act := d.handle(u, fsm.Event{Type: EventT3565Expired})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.NotificationPending || next.NotificationRetransmits != 0 || next.NotificationRetxPlain != nil {
		t.Fatalf("abort did not clear the procedure: %+v", next)
	}
	if findTimer(act.Timers, TimerT3565) != nil {
		t.Fatalf("T3565 re-armed after the fifth expiry")
	}
	if act.Reply != nil {
		t.Fatalf("unexpected follow-up after abort: %+v", act.Reply)
	}
}

// TestT3565Expiry_StaleFireTolerated — a fire racing the UE's
// response (pending already cleared) is a no-op.
func TestT3565Expiry_StaleFireTolerated(t *testing.T) {
	d := timerTestDispatcher()
	u := registeredUE()
	u.NotificationPending = false
	act := d.handle(u, fsm.Event{Type: EventT3565Expired})
	if act.Next != nil || len(act.Timers) != 0 {
		t.Fatalf("stale fire mutated state: %+v", act)
	}
}

// TestUplinkActivity_StopsT3565 — §5.6.3.3: a SERVICE REQUEST (the
// advance-counters event) stops T3565 alongside the reachability
// timers.
func TestUplinkActivity_StopsT3565(t *testing.T) {
	d := timerTestDispatcher()
	u := notifyingUE()

	act := d.handle(u, fsm.Event{
		Type: internalEventAdvanceCounters,
		Data: map[string]any{"ulCount": uint32(9)},
	})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.NotificationPending {
		t.Fatalf("NotificationPending survived a NAS connection establishment")
	}
	op := findTimer(act.Timers, TimerT3565)
	if op == nil || !op.Cancel {
		t.Fatalf("T3565 not cancelled: %+v", act.Timers)
	}
}

// fakeDownlink records SendDownlinkNAS calls (implements
// DownlinkSender).
type fakeDownlink struct {
	mu    sync.Mutex
	sent  [][]byte
	ranID []int64
	err   error
}

func (f *fakeDownlink) SendDownlinkNAS(_ string, _, ranUeNgapID int64, nasPDU []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, append([]byte(nil), nasPDU...))
	f.ranID = append(f.ranID, ranUeNgapID)
	return nil
}

// TestNotificationStartAndResponse_Rig — the sequencing glue over the
// UDSF rig: DispatchNotificationStart persists the pending state
// BEFORE the downlink send (persisted-before-I/O) and emits a secure
// NOTIFICATION; the UE's NOTIFICATION RESPONSE stops the procedure.
func TestNotificationStartAndResponse_Rig(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	dl := &fakeDownlink{}
	r.d.SetDownlinkSender(dl)

	u := securedRegisteredUE(t)
	u.NonThreeGPPAccess = true
	r.seedUE(t, u)

	if err := r.d.DispatchNotificationStart(ctx, u.AMFUENGAPID); err != nil {
		t.Fatalf("DispatchNotificationStart: %v", err)
	}
	if len(dl.sent) != 1 {
		t.Fatalf("downlink sends = %d, want 1", len(dl.sent))
	}
	got := r.loadUE(t, u.AMFUENGAPID)
	if !got.NotificationPending {
		t.Fatalf("NotificationPending not persisted")
	}
	if !bytes.Equal(got.NotificationRetxPlain, mustNAS(buildNotification(accessTypeNon3GPP))) {
		t.Fatalf("retx plain = % x", got.NotificationRetxPlain)
	}
	// The sent PDU is the secure wrap of the persisted plain.
	if len(dl.sent[0]) < 7 || dl.sent[0][0] != 0x7E || dl.sent[0][1] != SHTIntegrityCiphered {
		t.Fatalf("downlink not security-wrapped: % x", dl.sent[0][:2])
	}

	// A second start while pending is a silent no-op (T3565 covers).
	if err := r.d.DispatchNotificationStart(ctx, u.AMFUENGAPID); err != nil {
		t.Fatalf("second DispatchNotificationStart: %v", err)
	}
	if len(dl.sent) != 1 {
		t.Fatalf("duplicate NOTIFICATION sent")
	}

	// NOTIFICATION RESPONSE (0x66) stops the procedure. Build it under
	// the persisted counters.
	cur := r.loadUE(t, u.AMFUENGAPID)
	sec := securityCtxFromUE(cur)
	respPDU := wrapUplinkForTest(t, sec, SHTIntegrityCiphered, []byte{0x7E, 0x00, notificationRespMsgType})
	out, err := r.d.DispatchSecuredUplink(ctx, u.AMFUENGAPID, u.RANUENGAPID, respPDU)
	if err != nil {
		t.Fatalf("DispatchSecuredUplink(NotificationResponse): %v", err)
	}
	if out.Kind != OutcomeNone {
		t.Fatalf("outcome = %+v, want OutcomeNone", out)
	}
	final := r.loadUE(t, u.AMFUENGAPID)
	if final.NotificationPending || final.NotificationRetxPlain != nil {
		t.Fatalf("NOTIFICATION RESPONSE did not clear the procedure: %+v", final)
	}
}

// TestNotificationStart_SendFailureIsRecovered — persisted-before-
// send: a dead association at send time leaves the pending state (and
// the armed T3565) in place, so the retransmit loop recovers.
func TestNotificationStart_SendFailureIsRecovered(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	dl := &fakeDownlink{err: fmt.Errorf("association down")}
	r.d.SetDownlinkSender(dl)

	u := securedRegisteredUE(t)
	u.NonThreeGPPAccess = true
	r.seedUE(t, u)

	if err := r.d.DispatchNotificationStart(ctx, u.AMFUENGAPID); err != nil {
		t.Fatalf("DispatchNotificationStart: %v", err)
	}
	got := r.loadUE(t, u.AMFUENGAPID)
	if !got.NotificationPending {
		t.Fatalf("pending state lost on send failure")
	}
}
