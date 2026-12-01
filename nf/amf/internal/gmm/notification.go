// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// notification.go — the network-initiated notification procedure
// (TS 24.501 §5.6.3), the AMF's reachability tool for a UE registered
// over non-3GPP access: an N3IWF has no paging channel, so when
// downlink signalling or data arrives for a UE whose serving node is
// an N3IWF and whose NAS signalling connection is down, the AMF sends
// a NOTIFICATION message and starts T3565 (§5.6.3.2) instead of the
// §5.6.2 paging procedure.
//
// Message shape (TS 24.501 Table 8.2.23.1.1): plain header ‖ Access
// type IE (§9.11.2.1A, half-octet, "10" = non-3GPP access — the
// access whose user-plane resources / signalling are pending) ‖ spare
// half octet. Sent integrity-protected + ciphered under the UE's NAS
// security context, like every other network-initiated downlink.
//
// Timer discipline (§5.6.3.4 case a): "The network shall, on the
// first expiry of the timer T3565, retransmit the NOTIFICATION
// message and shall reset and start timer T3565. This retransmission
// is repeated four times, i.e. on the fifth expiry of timer T3565,
// the procedure shall be aborted." Stops (§5.6.3.3): SERVICE REQUEST
// / CONTROL PLANE SERVICE REQUEST / REGISTRATION REQUEST (via the
// reachability stop path), NOTIFICATION RESPONSE over non-3GPP
// access, an NGAP UE context resume / path switch request, and a
// DEREGISTRATION REQUEST collision (§5.6.3.4 case b — the record
// deletion orphans the timer; the stale fire no-ops).
//
// Honest boundary: this core models one access per UE. The spec's
// case a sends the NOTIFICATION "over 3GPP access" toward a UE that
// is CM-CONNECTED there; without a second registration leg the AMF
// sends it on the UE's recorded (non-3GPP) association — deliverable
// whenever the N3IWF's NAS transport for the UE is still up — and the
// T3565 retransmission covers the window in which the association is
// re-learned. On the fifth expiry §5.6.3.4 wants the SMF told the UE
// is unreachable; no Nsmf unreachability surface exists in this repo,
// so the abort is logged (documented in docs/features/non-3gpp-access.md).
package gmm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// TimerT3565 — NOTIFICATION retransmit timer ID (TS 24.501 §10.2
// Table 10.2.2).
const TimerT3565 = "T3565"

// notificationMsgType / notificationRespMsgType — TS 24.501 Table
// 9.7.1 (Notification 0x65, Notification response 0x66).
const (
	notificationMsgType     = 0x65
	notificationRespMsgType = 0x66
)

// Access type IE values (TS 24.501 §9.11.2.1A, octet 1 bits 1-2).
const (
	accessType3GPP    byte = 0x01
	accessTypeNon3GPP byte = 0x02
)

// buildNotification renders a plain NOTIFICATION (Notification,
// TS 24.501 §8.2.20 / Table 8.2.23.1.1) via the generated NAS codec
// (codecs/gen/nas, gennas.Notification.Encode):
//
//	octet 1: EPD = 0x7E
//	octet 2: SHT = 0 (plain — wrapped in the security envelope)
//	octet 3: MT = 0x65
//	octet 4: Access type (bits 1-2, §9.11.2.1A) + spare half octet
func buildNotification(accessType byte) ([]byte, error) {
	msg := &gennas.Notification{
		AccessType: gennas.AccessType{Value: accessType},
	}
	return msg.Encode()
}

// DispatchNotificationStart initiates the notification procedure
// toward a REGISTERED UE (TS 24.501 §5.6.3.2): build the NOTIFICATION
// with access type "non-3GPP access", persist the pending state + arm
// T3565 BEFORE the send (a failed send is recovered by the
// retransmission), then push the wrapped PDU on the UE's recorded
// association. A procedure already in flight is a silent no-op — the
// running T3565 loop already covers the new downlink trigger.
func (d *Dispatcher) DispatchNotificationStart(ctx context.Context, amfUeNgapID int64) error {
	if amfUeNgapID == 0 {
		return errors.New("gmm: amfUeNgapID is zero")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.State != UEStateRegistered {
		return fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	if u.NotificationPending {
		return nil // §5.6.3 procedure already running — T3565 covers it
	}

	plain, err := buildNotification(accessTypeNon3GPP)
	if err != nil {
		return fmt.Errorf("gmm: build NOTIFICATION: %w", err)
	}
	sec := securityCtxFromUE(u)
	wire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, plain)
	if err != nil {
		return fmt.Errorf("gmm: wrap NOTIFICATION: %w", err)
	}

	ev := fsm.Event{
		Type: internalEventNotificationSent,
		Data: map[string]any{
			"notificationRetxPlain": plain,
			"dlCount":               uint32(sec.DLCount + 1),
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return fmt.Errorf("gmm: persist notification-pending: %w", err)
	}

	if d.downlink == nil {
		return errors.New("gmm: no downlink sender wired")
	}
	if err := d.downlink.SendDownlinkNAS(u.GNBGlobalIDHex, amfUeNgapID, u.RANUENGAPID, wire); err != nil {
		// Persisted-before-send: T3565 retransmits recover.
		slog.Default().Warn("gmm: NOTIFICATION send failed — T3565 retransmission covers",
			"amfUeNgapId", amfUeNgapID, "err", err)
		return nil
	}
	slog.Default().Info("gmm: NOTIFICATION sent (non-3GPP access)",
		"amfUeNgapId", amfUeNgapID, "supi", u.SUPI)
	return nil
}

// DispatchNotificationResponse handles a security-wrapped
// NOTIFICATION RESPONSE from a REGISTERED UE. TS 24.501 §5.6.3.3:
// "Upon reception of NOTIFICATION RESPONSE message over non-3GPP
// access, the AMF shall stop timer T3565 and should notify the SMF
// that the UE is unreachable" — the response signals the UE could not
// establish over the other access. The SMF-unreachable leg is a
// documented boundary; the stop is real.
func (d *Dispatcher) DispatchNotificationResponse(ctx context.Context, amfUeNgapID, ranUeNgapID int64, securePDU []byte) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.State != UEStateRegistered {
		return nil, fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	if !u.NotificationPending {
		return nil, errors.New("gmm: NOTIFICATION RESPONSE with no notification in flight")
	}
	sec := securityCtxFromUE(u)
	plain, err := UnwrapUplinkSecure(sec, securePDU)
	if err != nil {
		return nil, fmt.Errorf("gmm: unwrap NotificationResponse: %w", err)
	}
	if len(plain) < 3 || plain[0] != 0x7e || plain[2] != notificationRespMsgType {
		return nil, fmt.Errorf("gmm: inner is not NotificationResponse (% x)", plain[:min3(len(plain), 6)])
	}
	ev := fsm.Event{
		Type: internalEventNotificationDone,
		Data: map[string]any{"ulCount": sec.ULCount},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist notification-done: %w", err)
	}
	slog.Default().Info("gmm: NOTIFICATION RESPONSE — UE cannot serve the pending downlink; T3565 stopped (SMF unreachability notification is a documented boundary)",
		"amfUeNgapId", amfUeNgapID, "supi", u.SUPI)
	return &Outcome{Kind: OutcomeNone, AMFUENGAPID: amfUeNgapID, RANUENGAPID: ranUeNgapID}, nil
}

// handleNotificationSent persists the in-flight notification and arms
// T3565 (TS 24.501 §5.6.3.2: "start timer T3565").
func (d *Dispatcher) handleNotificationSent(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.NotificationPending = true
	next.NotificationRetransmits = 0
	next.NotificationRetxPlain = getBytes(ev.Data, "notificationRetxPlain")
	next.DLCount = getU32(ev.Data, "dlCount")
	next.LastEventAt = now
	ops := []fsm.TimerOp{{
		ID:     TimerT3565,
		After:  timers.T3565,
		OnFire: fsm.Event{Type: EventT3565Expired},
	}}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleNotificationDone stops T3565 and clears the pending state —
// the NOTIFICATION RESPONSE stop condition (TS 24.501 §5.6.3.3). The
// Service Request / Registration Request stops ride reachabilityStops
// instead (the same uplink that stops paging stops the notification).
func (d *Dispatcher) handleNotificationDone(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.NotificationPending {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.NotificationPending = false
	next.NotificationRetransmits = 0
	next.NotificationRetxPlain = nil
	if ul, ok := ev.Data["ulCount"]; ok {
		next.ULCount = toU32(ul)
	}
	next.LastEventAt = now
	return fsm.Action{
		Next:   &next,
		Timers: []fsm.TimerOp{{ID: TimerT3565, Cancel: true}},
	}
}

// handleT3565Expired drives the NOTIFICATION retransmit loop
// (TS 24.501 §5.6.3.4 case a): retransmit + restart T3565, repeated
// four times; on the fifth expiry the procedure is aborted. The spec
// then has the AMF notify the SMF that the UE is unreachable (case a
// for non-3GPP-pending downlinks) — logged as a documented boundary;
// the UE's reachability supervision stays with the mobile reachable /
// implicit de-registration pair (§5.3.7). Each retransmission is
// re-wrapped under the then-current DL NAS COUNT (TS 33.501 §6.4.3.1).
func (d *Dispatcher) handleT3565Expired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.NotificationPending {
		return fsm.Action{} // stale fire — UE responded or is gone
	}
	now := time.Now().UTC()
	next := *u
	next.LastEventAt = now
	if int(u.NotificationRetransmits) >= timers.NASMaxRetransmit {
		// Fifth expiry: abort (§5.6.3.4 case a).
		slog.Default().Warn("gmm: T3565 exhausted — notification procedure aborted; UE unreachable (SMF notification is a documented boundary)",
			"amfUeNgapId", u.AMFUENGAPID, "supi", u.SUPI)
		next.NotificationPending = false
		next.NotificationRetransmits = 0
		next.NotificationRetxPlain = nil
		return fsm.Action{Next: &next}
	}
	sec := securityCtxFromUE(u)
	wire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, u.NotificationRetxPlain)
	if err != nil {
		slog.Default().Warn("gmm: T3565 retransmit wrap failed",
			"amfUeNgapId", u.AMFUENGAPID, "err", err)
		wire = nil
	}
	next.NotificationRetransmits++
	next.DLCount = sec.DLCount + 1
	ops := []fsm.TimerOp{{
		ID:     TimerT3565,
		After:  timers.T3565,
		OnFire: fsm.Event{Type: EventT3565Expired},
	}}
	act := fsm.Action{Next: &next, Timers: ops}
	if wire != nil {
		act.Reply = timerFollowUp{sendNAS: wire, ranUeNgapID: u.RANUENGAPID, gnbGlobalIDHex: u.GNBGlobalIDHex}
	}
	return act
}
