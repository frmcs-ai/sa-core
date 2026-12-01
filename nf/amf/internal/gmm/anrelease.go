// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// anrelease.go — the 5GMM side of AN Release (TS 23.502 §4.2.6): the
// NG-RAN node asks the AMF to release the UE-associated N2 connection
// (UE CONTEXT RELEASE REQUEST, TS 38.413 §8.3.2), the AMF deactivates
// each PDU session's user plane at the SMF (Nsmf_PDUSession
// UpdateSMContext with upCnxState=DEACTIVATED, TS 23.502 §4.2.6 step
// 5), commands the release (§8.3.3) and — on UE CONTEXT RELEASE
// COMPLETE — enters CM-IDLE for the UE, which arms the mobile
// reachable timer (TS 24.501 §5.3.7).
//
// Stateless-CNF shape (same conventions as handover.go): the
// in-flight release is a persisted UECtx flag (ANReleasing) guarded
// by the etcd-persistent TWaitUECtxRelease timer, written BEFORE any
// I/O toward the SMF or the RAN. A pod restart mid-release resumes
// from the flag; stale fires and duplicate NGAP messages no-op on it.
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

// ANReleaseInfo is what the NGAP layer needs after the AN-release
// request has been persisted: the identities for the UE CONTEXT
// RELEASE COMMAND and the PDU sessions whose user plane was
// deactivated (informational — the SMF calls already ran).
type ANReleaseInfo struct {
	RANUENGAPID int64
	SUPI        string
	// PDUSessions are the sessions the AMF asked the SMF to
	// deactivate (TS 23.502 §4.2.6 step 5).
	PDUSessions []PDUSessionRef
}

// ErrNoANRelease is returned when the UE has no AN release in flight
// for a complete/expiry that expected one.
var ErrNoANRelease = errors.New("gmm: no AN release in flight")

// ANReleaseSignaller is the NGAP send surface the AMF-initiated AN
// release needs (implemented by *ngap.Server; declared locally so gmm
// stays free of an NGAP import — same convention as Pager /
// HandoverSignaller). The send is best-effort: the release + guard
// have already persisted when it runs, so a failed send is recovered
// by the TWaitUECtxRelease expiry entering CM-IDLE locally.
type ANReleaseSignaller interface {
	// SendANReleaseCommand emits the UE CONTEXT RELEASE COMMAND
	// (TS 38.413 §9.2.2.5) toward the UE's serving gNB.
	SendANReleaseCommand(gnbGlobalIDHex string, amfUeNgapID, ranUeNgapID int64) error
}

// SetANReleaseSignaller wires the NGAP release-command surface after
// construction — same late-bound set-once convention as SetPager.
func (d *Dispatcher) SetANReleaseSignaller(s ANReleaseSignaller) { d.anSignal = s }

// DispatchANReleaseBySUPI is the AMF-initiated AN Release trigger
// (TS 23.502 §4.2.6 step 1 alternative — "the AMF may decide to
// release the NAS signalling connection"). Driven from the operator
// endpoint POST /debug/amf/an-release. The §8.3.2 request leg is
// skipped — the sequence enters directly at the same
// persist → SMF-deactivate → UE CONTEXT RELEASE COMMAND path the
// RAN-requested release uses (DispatchANReleaseRequested), and the
// COMPLETE closes it through the shared DispatchANReleaseComplete.
//
// A CM-IDLE UE is refused with ErrUEInCMIdle — there is no N2
// connection to release.
//
// Deliberately NOT called from the mobile-reachable-timer expiry:
// that timer only runs while the UE is CM-IDLE ("the mobile reachable
// timer shall be reset and started ... when the AMF releases the NAS
// signalling connection for the UE" and "shall be stopped when a NAS
// signalling connection is established", TS 24.501 §5.3.7), so by
// construction there is never an AN connection to release when it
// fires — §5.3.7's expiry behaviour is "the network stops sending
// paging messages", which handleMobileReachableExpired already does.
func (d *Dispatcher) DispatchANReleaseBySUPI(ctx context.Context, supi string) error {
	if supi == "" {
		return errors.New("gmm: supi is empty")
	}
	idx, err := ReadSUPIIndex(ctx, d.cfg.State, supi)
	if err != nil {
		return fmt.Errorf("gmm: resolve SUPI %q: %w", supi, err)
	}
	u, err := LoadUECtx(ctx, d.cfg.State, idx.AMFUENGAPID)
	if err != nil {
		return fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.CMIdle {
		return ErrUEInCMIdle
	}
	// Same sequence as the RAN-requested path: persist ANReleasing +
	// TWaitUECtxRelease, deactivate each PDU session's UP at the SMF
	// (TS 23.502 §4.2.6 step 5) — all before the Release Command send.
	info, err := d.DispatchANReleaseRequested(ctx, idx.AMFUENGAPID, 0)
	if err != nil {
		return err
	}
	if d.anSignal == nil {
		return errors.New("gmm: no AN-release signaller wired")
	}
	// UE CONTEXT RELEASE COMMAND (TS 38.413 §8.3.3.2). A failed send
	// is tolerated: the persisted guard performs the local CM-IDLE
	// transition on expiry.
	if err := d.anSignal.SendANReleaseCommand(u.GNBGlobalIDHex, idx.AMFUENGAPID, info.RANUENGAPID); err != nil {
		slog.Default().Warn("gmm: AMF-initiated AN release — Release Command send failed (guard will close locally)",
			"supi", supi, "amfUeNgapId", idx.AMFUENGAPID, "err", err)
		return nil
	}
	slog.Default().Info("gmm: AMF-initiated AN release — Release Command sent",
		"supi", supi, "amfUeNgapId", idx.AMFUENGAPID, "ranUeNgapId", info.RANUENGAPID)
	return nil
}

// DispatchANReleaseRequested validates and persists the AN-release
// trigger from a UE CONTEXT RELEASE REQUEST (TS 38.413 §8.3.2.2). On
// success the ANReleasing flag + TWaitUECtxRelease guard are persisted
// BEFORE the SMF deactivations run and before the caller sends the
// UE CONTEXT RELEASE COMMAND (persist-before-send). Idempotent: a
// repeated request while the release is in flight (TS 38.413 §8.3.2.3
// abnormal — the command may have crossed the repeat) returns the same
// info without re-dispatching.
func (d *Dispatcher) DispatchANReleaseRequested(ctx context.Context, amfUeNgapID, ranUeNgapID int64) (*ANReleaseInfo, error) {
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
	if u.HandoverPhase != HOPhaseNone {
		// The handover's own release path (§8.3.3 toward the source)
		// owns the UE context right now.
		return nil, fmt.Errorf("gmm: AN release refused — handover in flight (phase=%s)", u.HandoverPhase)
	}
	if ranUeNgapID != 0 && u.RANUENGAPID != ranUeNgapID {
		return nil, fmt.Errorf("gmm: RAN-UE-NGAP-ID %d does not match stored %d",
			ranUeNgapID, u.RANUENGAPID)
	}
	info := &ANReleaseInfo{
		RANUENGAPID: u.RANUENGAPID,
		SUPI:        u.SUPI,
		PDUSessions: append([]PDUSessionRef(nil), u.PDUSessions...),
	}
	if u.ANReleasing {
		return info, nil // duplicate request — release already in flight
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventANReleaseStarted}); err != nil {
		return nil, fmt.Errorf("gmm: persist AN release: %w", err)
	}

	// TS 23.502 §4.2.6 step 5: "the AMF requests the SMF to deactivate
	// the UP connection of the PDU Session" — Nsmf_PDUSession
	// UpdateSMContext, upCnxState=DEACTIVATED. Best-effort per session,
	// after the persist and outside the per-entity lock (same posture
	// as updateSMContextsAfterHandover): a failed deactivation leaves
	// that session's DL FAR forwarding at a dead gNB tunnel until the
	// next SM interaction — logged, not fatal to the release.
	d.deactivateSMContexts(ctx, u)

	return info, nil
}

// deactivateSMContexts drives the per-session UP deactivation of
// TS 23.502 §4.2.6 step 5 toward the SMF.
func (d *Dispatcher) deactivateSMContexts(ctx context.Context, u *UECtx) {
	log := slog.Default()
	if d.cfg.Nsmf == nil {
		if len(u.PDUSessions) > 0 {
			log.Warn("gmm: AN release but Nsmf not wired — UP deactivation skipped",
				"amfUeNgapId", u.AMFUENGAPID)
		}
		return
	}
	for _, s := range u.PDUSessions {
		if s.SmContextRef == "" {
			continue
		}
		if err := d.cfg.Nsmf.UpdateSMContextUpCnx(ctx, s.SmContextRef, "DEACTIVATED"); err != nil {
			log.Warn("gmm: AN release — SMF UP deactivation failed (continuing)",
				"amfUeNgapId", u.AMFUENGAPID, "pduSessionId", s.PDUSessionID, "err", err)
			continue
		}
		log.Info("gmm: AN release — PDU session UP deactivated at SMF",
			"amfUeNgapId", u.AMFUENGAPID, "pduSessionId", s.PDUSessionID,
			"smContextRef", s.SmContextRef)
	}
}

// DispatchANReleaseComplete closes the AN release on UE CONTEXT
// RELEASE COMPLETE (TS 38.413 §8.3.3.2): the UE enters CM-IDLE and the
// mobile reachable timer starts ("the mobile reachable timer shall be
// reset and started ... when the AMF releases the NAS signalling
// connection for the UE", TS 24.501 §5.3.7). Returns ErrNoANRelease
// when no AN release is in flight — e.g. a RELEASE COMPLETE from a
// cancelled handover's target release, which must NOT flip a still-
// connected UE to CM-IDLE.
func (d *Dispatcher) DispatchANReleaseComplete(ctx context.Context, amfUeNgapID int64) error {
	if amfUeNgapID == 0 {
		return errors.New("gmm: amfUeNgapID is zero")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if !u.ANReleasing {
		return ErrNoANRelease
	}
	_, err = d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventANReleaseComplete})
	return err
}

// --- pure fsm handlers ---

// handleANReleaseStarted persists the in-flight release and arms the
// TWaitUECtxRelease guard (same guard the handover's §8.3.3 release
// leg uses; the two procedures are mutually exclusive per UE, so the
// timer ID is shared but never double-armed).
func (d *Dispatcher) handleANReleaseStarted(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || u.ANReleasing || u.HandoverPhase != HOPhaseNone {
		return fsm.Action{} // stale / duplicate trigger
	}
	next := *u
	next.ANReleasing = true
	next.LastEventAt = time.Now().UTC()
	ops := []fsm.TimerOp{{
		ID:     TimerTWaitUECtxRelease,
		After:  timers.TWaitUECtxRelease,
		OnFire: fsm.Event{Type: EventANReleaseGuardExpired},
	}}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleANReleaseComplete marks the UE CM-IDLE, arms the mobile
// reachable timer (TS 24.501 §5.3.7) and stops the guard. Reached from
// UE CONTEXT RELEASE COMPLETE; the guard expiry performs the identical
// transition so a lost COMPLETE cannot leave the UE half-connected.
func (d *Dispatcher) handleANReleaseComplete(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.ANReleasing {
		return fsm.Action{} // stale — no release in flight
	}
	next := *u
	next.ANReleasing = false
	next.CMIdle = true
	next.LastEventAt = time.Now().UTC()
	ops := []fsm.TimerOp{
		{ID: TimerTWaitUECtxRelease, Cancel: true},
		{
			ID:     TimerMobileReachable,
			After:  timers.MobileReachable,
			OnFire: fsm.Event{Type: EventMobileReachableExpired},
		},
	}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleANReleaseGuardExpired performs the local half of the release
// when the RAN never answered the UE CONTEXT RELEASE COMMAND
// (TS 38.413 §8.3.3 — mirror of the handover leg's
// handleTWaitUECtxReleaseExpired): the UE is treated as released and
// enters CM-IDLE anyway. Stale fires (COMPLETE won the race) no-op.
func (d *Dispatcher) handleANReleaseGuardExpired(u *UECtx, ev fsm.Event) fsm.Action {
	if !u.ANReleasing {
		return fsm.Action{} // stale fire
	}
	return d.handleANReleaseComplete(u, ev)
}
