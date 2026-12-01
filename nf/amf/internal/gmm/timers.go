// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// timers.go — network-side 5GMM supervision timers beyond the
// registration-path T3560/T3550: the T3513 paging retransmit loop
// (TS 24.501 §5.6.2.2.1) and the mobile reachable / implicit
// de-registration pair (TS 24.501 §5.3.7). All durations come from
// infra/timers (spec-verified constants); all arming goes through the
// persistent scheduler via fsm.TimerOp so the timers survive pod
// death. Retransmit counters live in the persisted UECtx for the same
// reason.
package gmm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// Timer IDs — stable strings, same convention as TimerT3560: a peer
// AMF replica reading a UDSF record can correlate the (entity,
// timerID) tuple with the scheduler entries it inherited.
const (
	// TimerT3513 — paging retransmit (TS 24.501 §10.2 Table 10.2.2,
	// started on transmission of the paging request).
	TimerT3513 = "T3513"
	// TimerMobileReachable — reachability supervision, started when
	// the AMF releases the UE's NAS signalling connection
	// (TS 24.501 §5.3.7).
	TimerMobileReachable = "MOBILE-REACHABLE"
	// TimerImplicitDereg — started on mobile-reachable expiry; on ITS
	// expiry the AMF implicitly de-registers the UE (TS 24.501 §5.3.7).
	TimerImplicitDereg = "IMPLICIT-DEREG"
)

// Pager reinitiates NGAP Paging on T3513 expiry ("upon expiry of
// timer T3513, the network may reinitiate paging" — TS 24.501
// §5.6.2.2.1). Implemented by *ngap.Server (PageIdleUE); declared
// locally so gmm stays free of an NGAP import.
type Pager interface {
	PageIdleUE(ctx context.Context, gnbGlobalIDHex string, fiveGTMSI []byte) (int, error)
}

// SetPager wires the NGAP paging surface after construction — the
// NGAP server is built after the gmm dispatcher (it takes the
// dispatcher as a constructor argument), so the reverse edge is
// late-bound. Must be called before the AMF starts serving traffic;
// same set-once convention as the scheduler-holder wiring in app.go.
func (d *Dispatcher) SetPager(p Pager) { d.pager = p }

// DownlinkSender pushes an out-of-band downlink NAS PDU to a UE's
// live gNB association (implemented by *ngap.Server; declared locally
// so gmm stays free of an NGAP import — same convention as Pager).
// Used by the network-initiated procedures (Identity Request
// retransmit, Configuration Update Command, MT Deregistration
// Request), whose downlinks are not replies to an inbound NGAP
// message. gnbGlobalIDHex is the UE's serving gNB from the UDSF
// UECtx — a routing hint letting the NGAP layer forward the PDU to
// the pod owning that gNB's SCTP association when this pod holds no
// live binding (cross-pod N2 forwarding, an implementation-
// architecture mechanism; empty hint = pod-local only).
type DownlinkSender interface {
	SendDownlinkNAS(gnbGlobalIDHex string, amfUeNgapID, ranUeNgapID int64, nasPDU []byte) error
}

// SetDownlinkSender wires the NGAP downlink surface after
// construction — same late-bound set-once convention as SetPager.
func (d *Dispatcher) SetDownlinkSender(s DownlinkSender) { d.downlink = s }

// timerFollowUp is the Action.Reply payload a timer-expiry handler
// returns when the expiry needs I/O the pure handler cannot perform
// (re-paging via NGAP, SBI cleanup on implicit de-registration).
// OnTimerExpired interprets it after the per-entity lock is released.
type timerFollowUp struct {
	// repage — reinitiate paging (T3513 expiry, TS 24.501 §5.6.2.2.1).
	repage         bool
	gnbGlobalIDHex string
	fiveGTMSI      []byte

	// implicitDereg — release the implicitly de-registered UE's
	// network-side resources (TS 24.501 §5.3.7). Also reused by the
	// T3522 final expiry: "on the fifth expiry of timer T3522, the
	// de-registration procedure shall be aborted. The network shall
	// change to the state 5GMM-DEREGISTERED" (TS 24.501 §5.5.2.3.5
	// case a) — the network-side cleanup is identical.
	implicitDereg bool
	supi          string
	pduSessions   []PDUSessionRef
	snssais       []NssfSnssai

	// sendNAS — retransmit a downlink NAS PDU (T3570 / T3555 / T3522
	// expiry). The PDU was built inside the handler (pure CPU work);
	// the actual NGAP send is I/O and runs here, outside the
	// per-entity lock. gnbGlobalIDHex (shared with the repage case
	// above) carries the serving-gNB routing hint for the
	// DownlinkSender — the expiry fires on the scheduler leader, which
	// may not be the pod owning the UE's association.
	sendNAS     []byte
	ranUeNgapID int64

	// hoPrepFailure — tell the source gNB the handover preparation
	// failed (TS 38.413 §8.4.1.3; THandoverPrep expiry).
	hoPrepFailure bool
	hoSourceGnb   string
	hoSourceRanID int64
	// hoReleaseTarget — release the target gNB's prepared UE context
	// (TS 38.413 §8.3.3.2; THandoverPrep / TRelocOverall expiry).
	hoReleaseTarget bool
	hoTargetGnb     string
	hoTargetRanID   int64
}

// DispatchPagingStarted is invoked by the Namf_Communication layer
// after an NGAP Paging was transmitted for this UE. It arms T3513 so
// the paging is reinitiated if the UE stays silent (TS 24.501
// §5.6.2.2.1). No-op when the persistent scheduler is not wired —
// paging then stays single-shot, matching the pre-timer behaviour.
func (d *Dispatcher) DispatchPagingStarted(ctx context.Context, amfUeNgapID int64) error {
	if amfUeNgapID == 0 {
		return errors.New("gmm: amfUeNgapID is zero")
	}
	// Count the paging DECISION here, before the scheduler gate: an
	// estate running without T3513 supervision still pages, and a
	// paging rate that reads zero because a timer substrate is off
	// would be another gauge lying by omission.
	d.obsPagingSent()
	if d.cfg.Scheduler == nil {
		return nil
	}
	_, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventPagingStarted})
	return err
}

// DispatchNASConnectionRelease is invoked by the NGAP layer when the
// UE's NAS signalling connection is released (its gNB association
// died). Arms the mobile reachable timer: "the mobile reachable timer
// shall be reset and started ... when the AMF releases the NAS
// signalling connection for the UE" (TS 24.501 §5.3.7). No-op when
// the persistent scheduler is not wired.
func (d *Dispatcher) DispatchNASConnectionRelease(ctx context.Context, amfUeNgapID int64) error {
	if amfUeNgapID == 0 {
		return errors.New("gmm: amfUeNgapID is zero")
	}
	if d.cfg.Scheduler == nil {
		return nil
	}
	_, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventNASConnRelease})
	return err
}

// handlePagingStarted records the in-flight paging and arms T3513.
// Paging targets a REGISTERED UE (it needs the 5G-TMSI assigned at
// Registration Accept); anything else is a stale trigger and is
// ignored without touching state.
func (d *Dispatcher) handlePagingStarted(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.PagingPending = true
	next.PagingRetransmits = 0
	next.LastEventAt = now
	// Arm T3513 (TS 24.501 §10.2 Table 10.2.2 — started on
	// transmission of the paging request).
	ops := []fsm.TimerOp{{
		ID:     TimerT3513,
		After:  timers.T3513,
		OnFire: fsm.Event{Type: EventT3513Expired},
	}}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleT3513Expired drives the paging retransmit loop. The scheduler's
// Cancel is best-effort (cancel/fire races are possible), so a fire
// arriving after the UE responded — PagingPending already cleared — is
// tolerated as a no-op.
func (d *Dispatcher) handleT3513Expired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.PagingPending {
		return fsm.Action{} // stale fire — UE responded or is gone
	}
	now := time.Now().UTC()
	next := *u
	next.LastEventAt = now
	if int(u.PagingRetransmits) >= timers.NASMaxRetransmit {
		// Bounded retransmission exhausted: stop paging. "Upon expiry
		// of timer T3513, the network may reinitiate paging"
		// (TS 24.501 §5.6.2.2.1) — MAY, and after NASMaxRetransmit
		// rounds the AMF gives up. The SMF's ATTEMPTING_TO_REACH_UE
		// stands; UE reachability supervision falls to the mobile
		// reachable timer (TS 24.501 §5.3.7).
		next.PagingPending = false
		next.PagingRetransmits = 0
		return fsm.Action{Next: &next}
	}
	next.PagingRetransmits++
	ops := []fsm.TimerOp{{
		ID:     TimerT3513,
		After:  timers.T3513,
		OnFire: fsm.Event{Type: EventT3513Expired},
	}}
	// The actual re-page is NGAP I/O the pure handler cannot perform;
	// OnTimerExpired executes it from the follow-up reply.
	return fsm.Action{
		Next:   &next,
		Timers: ops,
		Reply: timerFollowUp{
			repage:         true,
			gnbGlobalIDHex: u.GNBGlobalIDHex,
			fiveGTMSI:      append([]byte(nil), u.GUTITMSI...),
		},
	}
}

// handleNASConnRelease marks the UE CM-IDLE and arms the mobile
// reachable timer (TS 24.501 §5.3.7). Only a REGISTERED UE is
// supervised for reachability — a UE that dropped mid-registration
// ages out via the reject path instead.
func (d *Dispatcher) handleNASConnRelease(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.CMIdle = true
	// The anchor the derived mobile-reachable deadline is computed
	// from (reachability.go). Stamped here and nowhere else.
	next.CMIdleSince = now
	next.MRExpiredAt = time.Time{}
	next.LastEventAt = now
	ops := []fsm.TimerOp{{
		ID:     TimerMobileReachable,
		After:  timers.MobileReachable,
		OnFire: fsm.Event{Type: EventMobileReachableExpired},
	}}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleMobileReachableExpired implements the first half of TS 24.501
// §5.3.7 expiry handling: "typically the network stops sending paging
// messages to the UE on the first expiry" and "upon expiry of the
// mobile reachable timer the network shall start the implicit
// de-registration timer".
//
// No AN release is triggered here: the mobile reachable timer only
// runs while the UE is CM-IDLE (§5.3.7 — it starts "when the AMF
// releases the NAS signalling connection" and stops "when a NAS
// signalling connection is established"), so by construction there is
// never an N2 connection to release when it fires. The AMF-initiated
// AN release trigger is the admin surface (DispatchANReleaseBySUPI).
func (d *Dispatcher) handleMobileReachableExpired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.CMIdle {
		return fsm.Action{} // stale fire — a NAS connection came back
	}
	now := time.Now().UTC()
	next := *u
	next.PagingPending = false
	next.PagingRetransmits = 0
	// Drop any page-then-send queue: the UE never answered the paging,
	// so the deferred network-initiated procedures expire with the
	// mobile reachable timer (their reachability premise is gone; the
	// implicit-dereg path would clear them with the record anyway).
	next.PendingProcs = nil
	// Marks the phase change so a recovery rebuilds IMPLICIT-DEREG
	// rather than restarting the reachability clock.
	next.MRExpiredAt = now
	next.LastEventAt = now
	ops := []fsm.TimerOp{
		{ID: TimerT3513, Cancel: true},
		{
			ID:     TimerImplicitDereg,
			After:  timers.ImplicitDereg,
			OnFire: fsm.Event{Type: EventImplicitDeregExpired},
		},
	}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleImplicitDeregExpired implements the second half of TS 24.501
// §5.3.7: "if the implicit de-registration timer expires before the
// UE contacts the network, the network shall implicitly de-register
// the UE". Deleting the UDSF record IS the de-registration in this
// architecture (same convention as the UE-originating path in
// deregistration.go); the SBI-side cleanup (SMF release, NSAC
// DECREASE, SUPI index) is I/O and therefore runs in the
// OnTimerExpired follow-up, carried by the reply.
func (d *Dispatcher) handleImplicitDeregExpired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.CMIdle {
		return fsm.Action{} // stale fire — a NAS connection came back
	}
	return fsm.Action{
		Next:   fsm.Tombstone,
		Timers: []fsm.TimerOp{{ID: TimerT3513, Cancel: true}},
		Reply: timerFollowUp{
			implicitDereg: true,
			supi:          u.SUPI,
			pduSessions:   append([]PDUSessionRef(nil), u.PDUSessions...),
			snssais:       candidateSnssais(u),
		},
	}
}

// reachabilityStops returns the timer cancels for "the mobile
// reachable timer shall be stopped when a NAS signalling connection
// is established" / "the implicit de-registration timer shall be
// stopped when a NAS signalling connection is established for the UE"
// (TS 24.501 §5.3.7), the T3513 stop on an integrity-protected UE
// response (TS 24.501 §5.6.2.2.1), and the T3565 stop on a SERVICE
// REQUEST / REGISTRATION REQUEST closing a notification procedure
// (TS 24.501 §5.6.3.3), and clears the matching flags on next. Nil
// when nothing was armed, so nil-scheduler deployments never emit
// TimerOps from plain uplink activity.
func reachabilityStops(u *UECtx, next *UECtx) []fsm.TimerOp {
	if !u.PagingPending && !u.CMIdle && !u.NotificationPending {
		return nil
	}
	// Cancel only what the flags say is actually armed.
	//
	// This runs on EVERY uplink from a CM-IDLE UE — Service Request is
	// the highest-rate procedure in the network (~3.9M/s at 500M), so
	// this function is the single largest producer of timer operations
	// in the core. Emitting all four unconditionally made three of
	// every four a round trip to the timer store to delete something
	// that was never there. The flags are already checked above to
	// decide whether to emit anything at all; using them to decide
	// WHICH costs nothing and removes ~75% of the load.
	ops := make([]fsm.TimerOp, 0, 4)
	if u.PagingPending {
		ops = append(ops, fsm.TimerOp{ID: TimerT3513, Cancel: true})
	}
	if u.CMIdle {
		// Armed as a pair on NAS release, and mobile-reachable expiry
		// is the only thing that arms implicit-dereg — so CM-IDLE is
		// exactly the condition under which either can exist.
		ops = append(ops,
			fsm.TimerOp{ID: TimerMobileReachable, Cancel: true},
			fsm.TimerOp{ID: TimerImplicitDereg, Cancel: true})
	}
	if u.NotificationPending {
		ops = append(ops, fsm.TimerOp{ID: TimerT3565, Cancel: true})
	}

	next.PagingPending = false
	next.PagingRetransmits = 0
	next.CMIdle = false
	next.CMIdleSince = time.Time{}
	next.MRExpiredAt = time.Time{}
	next.NotificationPending = false
	next.NotificationRetransmits = 0
	next.NotificationRetxPlain = nil
	return ops
}

// runTimerFollowUp executes the I/O half of a timer expiry after the
// per-entity lock is released: the T3513 re-page and the implicit
// de-registration SBI cleanup. Best-effort throughout — the state
// transition already persisted; a failed side effect is retried by
// the next timer round (re-page) or reconciled by the peers' own
// TTLs (SBI cleanup).
func (d *Dispatcher) runTimerFollowUp(ctx context.Context, entityKey string, fu timerFollowUp) {
	log := slog.Default()
	switch {
	case fu.repage:
		if d.pager == nil {
			log.Warn("gmm: T3513 expired but no pager wired; paging not reinitiated",
				"entityKey", entityKey)
			return
		}
		n, err := d.pager.PageIdleUE(ctx, fu.gnbGlobalIDHex, fu.fiveGTMSI)
		if err != nil {
			log.Warn("gmm: T3513 re-page failed", "entityKey", entityKey, "err", err)
			return
		}
		log.Info("gmm: T3513 expiry — paging reinitiated",
			"entityKey", entityKey, "gnbs", n)
	case fu.implicitDereg:
		d.releaseUEResources(ctx, fu.supi, fu.pduSessions, fu.snssais)
		if fu.supi != "" {
			if err := DeleteSUPIIndex(ctx, d.cfg.State, fu.supi); err != nil {
				log.Warn("gmm: implicit dereg — SUPI index delete failed (continuing)",
					"supi", fu.supi, "err", err)
			}
		}
		log.Info("gmm: UE implicitly de-registered",
			"entityKey", entityKey, "supi", fu.supi)
	case fu.hoPrepFailure || fu.hoReleaseTarget:
		// Handover guard expiry (THandoverPrep / TRelocOverall): the
		// abort already persisted; the NGAP notifications toward the
		// gNBs are best-effort (TS 38.413 §8.4.1.3 / §8.3.3.2).
		if d.hoSignal == nil {
			log.Warn("gmm: handover guard expired but no handover signaller wired",
				"entityKey", entityKey)
			return
		}
		if fu.hoPrepFailure {
			amfUeNgapID := amfUeNgapIDFromEntityKey(entityKey)
			if err := d.hoSignal.SendHandoverPreparationFailure(fu.hoSourceGnb, amfUeNgapID, fu.hoSourceRanID); err != nil {
				log.Warn("gmm: handover preparation failure send failed",
					"entityKey", entityKey, "gnb", fu.hoSourceGnb, "err", err)
			}
		}
		if fu.hoReleaseTarget {
			amfUeNgapID := amfUeNgapIDFromEntityKey(entityKey)
			if err := d.hoSignal.SendUEContextReleaseCommand(fu.hoTargetGnb, amfUeNgapID, fu.hoTargetRanID, true); err != nil {
				log.Warn("gmm: target UE context release send failed",
					"entityKey", entityKey, "gnb", fu.hoTargetGnb, "err", err)
			}
		}
		log.Info("gmm: handover guard expiry handled",
			"entityKey", entityKey,
			"prepFailureToSource", fu.hoPrepFailure,
			"releaseTarget", fu.hoReleaseTarget)
	case len(fu.sendNAS) > 0:
		if d.downlink == nil {
			log.Warn("gmm: NAS retransmit requested but no downlink sender wired",
				"entityKey", entityKey)
			return
		}
		amfUeNgapID := amfUeNgapIDFromEntityKey(entityKey)
		if err := d.downlink.SendDownlinkNAS(fu.gnbGlobalIDHex, amfUeNgapID, fu.ranUeNgapID, fu.sendNAS); err != nil {
			// Best-effort: the state transition (counter increment +
			// re-arm) already persisted; the next expiry retries.
			log.Warn("gmm: NAS retransmit failed",
				"entityKey", entityKey, "err", err)
			return
		}
		log.Info("gmm: NAS retransmitted on timer expiry",
			"entityKey", entityKey, "bytes", len(fu.sendNAS))
	}
}

// amfUeNgapIDFromEntityKey inverts RecordIDFor ("ue-%020d").
func amfUeNgapIDFromEntityKey(entityKey string) int64 {
	var id int64
	_, _ = fmt.Sscanf(entityKey, "ue-%d", &id)
	return id
}
