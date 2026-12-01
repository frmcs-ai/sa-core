// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pending.go — page-then-send composition for network-initiated NAS
// procedures targeting a CM-IDLE UE. TS 24.501 §5.4.4.1: "When the UE
// is in 5GMM-IDLE mode, the AMF may use the paging or notification
// procedure to initiate the generic UE configuration update
// procedure"; TS 23.502 §4.2.2.3.3 gives network-initiated
// de-registration the same escape hatch.
//
// Mechanics: the procedure (type + parameters) is persisted on the
// UECtx as a PendingProc, the UE is paged (or — non-3GPP access —
// notified, TS 24.501 §5.6.3), and when the UE re-establishes the NAS
// signalling connection with a SERVICE REQUEST the queue is drained
// through each procedure's existing dispatch entry. Bounds:
//
//   - one pending procedure per type (a second queue attempt of the
//     same type is refused);
//   - the queue is dropped on mobile-reachable expiry — "typically
//     the network stops sending paging messages to the UE on the
//     first expiry" (TS 24.501 §5.3.7) — and dies with the record on
//     implicit de-registration (the tombstone clears everything).
//
// A UE that re-attaches with a fresh REGISTRATION REQUEST allocates a
// NEW context; the old record's queue ages out with the old record
// (documented residual in docs/features/call-flows.md scenario 8).
package gmm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// Pending procedure types.
const (
	// PendingProcGUTIRealloc — CONFIGURATION UPDATE COMMAND carrying a
	// fresh 5G-GUTI (TS 24.501 §5.4.4.2).
	PendingProcGUTIRealloc = "GUTI-REALLOC"
	// PendingProcMTDereg — DEREGISTRATION REQUEST (UE terminated,
	// TS 24.501 §5.5.2.3.1).
	PendingProcMTDereg = "MT-DEREG"
)

// PendingProc is one queued network-initiated procedure.
type PendingProc struct {
	Type string `json:"type"`
	// Rereg + Cause parameterise PendingProcMTDereg (the
	// re-registration indication and the optional 5GMM cause).
	Rereg bool  `json:"rereg,omitempty"`
	Cause uint8 `json:"cause,omitempty"`
	// QueuedAt is when the procedure was deferred.
	QueuedAt time.Time `json:"queuedAt"`
}

// ErrProcedureQueued reports that the target UE is CM-IDLE and the
// procedure was queued + the UE paged (page-then-send, TS 24.501
// §5.4.4.1). The admin surface maps it to 202.
var ErrProcedureQueued = errors.New("gmm: UE is CM-IDLE; procedure queued and UE paged (TS 24.501 §5.4.4.1)")

// ErrProcedureAlreadyQueued bounds the queue to one pending procedure
// per type.
var ErrProcedureAlreadyQueued = errors.New("gmm: a procedure of this type is already queued for the UE")

// queueReply is the fsm.Action.Reply of internalEventProcQueued.
type queueReply struct {
	queued    bool
	duplicate bool
	// paging identity for the follow-up page (outside the lock).
	gnbGlobalIDHex string
	fiveGTMSI      []byte
	non3gpp        bool
}

// drainReply is the fsm.Action.Reply of internalEventProcsDrained.
type drainReply struct {
	supi  string
	procs []PendingProc
}

// DispatchGUTIReallocationOrQueue runs DispatchGUTIReallocation and,
// when the UE is CM-IDLE, composes page-then-send instead of refusing:
// the reallocation is queued, the UE paged, and ErrProcedureQueued
// returned. The queued procedure runs through the ordinary
// DispatchGUTIReallocation when the UE's SERVICE REQUEST arrives.
func (d *Dispatcher) DispatchGUTIReallocationOrQueue(ctx context.Context, supi string) error {
	err := d.DispatchGUTIReallocation(ctx, supi)
	if !errors.Is(err, ErrUEInCMIdle) {
		return err
	}
	return d.queueAndReach(ctx, supi, PendingProc{Type: PendingProcGUTIRealloc})
}

// DispatchNetworkDeregistrationOrQueue — same composition for the
// network-initiated de-registration (TS 23.502 §4.2.2.3.3: for a
// CM-IDLE UE the AMF may page first).
func (d *Dispatcher) DispatchNetworkDeregistrationOrQueue(ctx context.Context, supi string, rereg bool, cause uint8) error {
	err := d.DispatchNetworkDeregistration(ctx, supi, rereg, cause)
	if !errors.Is(err, ErrUEInCMIdle) {
		return err
	}
	return d.queueAndReach(ctx, supi, PendingProc{Type: PendingProcMTDereg, Rereg: rereg, Cause: cause})
}

// queueAndReach persists the pending procedure (one per type) and
// triggers the reachability procedure that fits the UE's access:
// NGAP Paging + T3513 for a 3GPP UE (TS 24.501 §5.6.2), NOTIFICATION
// + T3565 for a non-3GPP UE (§5.6.3). Persist-before-page — a paging
// that outruns its queue entry could drain nothing.
func (d *Dispatcher) queueAndReach(ctx context.Context, supi string, p PendingProc) error {
	idx, err := ReadSUPIIndex(ctx, d.cfg.State, supi)
	if err != nil {
		return fmt.Errorf("gmm: resolve SUPI %q: %w", supi, err)
	}
	p.QueuedAt = time.Now().UTC()
	reply, err := d.pd.Dispatch(ctx, RecordIDFor(idx.AMFUENGAPID), fsm.Event{
		Type: internalEventProcQueued,
		Data: map[string]any{"proc": p},
	})
	if err != nil {
		return fmt.Errorf("gmm: persist pending procedure: %w", err)
	}
	qr, ok := reply.(queueReply)
	if !ok {
		return errors.New("gmm: pending-procedure queue refused (UE not REGISTERED)")
	}
	if qr.duplicate {
		return ErrProcedureAlreadyQueued
	}
	if !qr.queued {
		// The UE went CM-CONNECTED between the CM-IDLE check and the
		// queue attempt — run the procedure directly.
		return d.runPendingProc(ctx, supi, p)
	}

	log := slog.Default()
	if qr.non3gpp {
		if err := d.DispatchNotificationStart(ctx, idx.AMFUENGAPID); err != nil {
			log.Warn("gmm: pending procedure queued but notification start failed",
				"supi", supi, "type", p.Type, "err", err)
		}
		return ErrProcedureQueued
	}
	if d.pager == nil {
		log.Warn("gmm: pending procedure queued but no pager wired; waiting for UE-originated contact",
			"supi", supi, "type", p.Type)
		return ErrProcedureQueued
	}
	if len(qr.fiveGTMSI) != 4 || qr.gnbGlobalIDHex == "" {
		log.Warn("gmm: pending procedure queued but UE lacks paging identity",
			"supi", supi, "type", p.Type)
		return ErrProcedureQueued
	}
	n, err := d.pager.PageIdleUE(ctx, qr.gnbGlobalIDHex, qr.fiveGTMSI)
	if err != nil {
		log.Warn("gmm: pending procedure queued but paging failed",
			"supi", supi, "type", p.Type, "err", err)
		return ErrProcedureQueued
	}
	if n > 0 {
		// Arm T3513 so the paging is reinitiated while the procedure
		// waits (TS 24.501 §5.6.2.2.1) — same follow-up the
		// Namf_Communication paging path performs.
		if err := d.DispatchPagingStarted(ctx, idx.AMFUENGAPID); err != nil {
			log.Warn("gmm: arm T3513 after pending-procedure page failed",
				"supi", supi, "err", err)
		}
	}
	log.Info("gmm: network-initiated procedure queued; UE paged",
		"supi", supi, "type", p.Type, "gnbs", n)
	return ErrProcedureQueued
}

// RunPendingProcedures drains the queue after the UE re-established
// its NAS signalling connection: pop every queued procedure
// atomically (under the per-entity lock), then run each through its
// existing dispatch entry — the UE is CM-CONNECTED now, so the
// ordinary CM-IDLE guard passes. Best-effort per procedure; a failure
// is logged, not re-queued (the operator surface can re-trigger).
func (d *Dispatcher) RunPendingProcedures(ctx context.Context, amfUeNgapID int64) {
	log := slog.Default()
	reply, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{Type: internalEventProcsDrained})
	if err != nil {
		log.Warn("gmm: pending-procedure drain failed", "amfUeNgapId", amfUeNgapID, "err", err)
		return
	}
	dr, ok := reply.(drainReply)
	if !ok || len(dr.procs) == 0 {
		return
	}
	for _, p := range dr.procs {
		if err := d.runPendingProc(ctx, dr.supi, p); err != nil {
			log.Warn("gmm: queued procedure failed after paging",
				"supi", dr.supi, "type", p.Type, "err", err)
			continue
		}
		log.Info("gmm: queued procedure executed after UE contact",
			"supi", dr.supi, "type", p.Type)
	}
}

// runPendingProc routes one queued procedure into its ordinary
// dispatch entry.
func (d *Dispatcher) runPendingProc(ctx context.Context, supi string, p PendingProc) error {
	switch p.Type {
	case PendingProcGUTIRealloc:
		return d.DispatchGUTIReallocation(ctx, supi)
	case PendingProcMTDereg:
		return d.DispatchNetworkDeregistration(ctx, supi, p.Rereg, p.Cause)
	default:
		return fmt.Errorf("gmm: unknown pending procedure type %q", p.Type)
	}
}

// handleProcQueued appends the pending procedure (one per type) for a
// REGISTERED, CM-IDLE UE. A UE that is CM-CONNECTED again answers
// queued=false so the caller runs the procedure directly instead.
func (d *Dispatcher) handleProcQueued(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered {
		return fsm.Action{}
	}
	p, ok := ev.Data["proc"].(PendingProc)
	if !ok || p.Type == "" {
		return fsm.Action{}
	}
	if !u.CMIdle {
		return fsm.Action{Reply: queueReply{queued: false}}
	}
	for _, q := range u.PendingProcs {
		if q.Type == p.Type {
			return fsm.Action{Reply: queueReply{duplicate: true}}
		}
	}
	now := time.Now().UTC()
	next := *u
	next.PendingProcs = append(append([]PendingProc(nil), u.PendingProcs...), p)
	next.LastEventAt = now
	return fsm.Action{
		Next: &next,
		Reply: queueReply{
			queued:         true,
			gnbGlobalIDHex: u.GNBGlobalIDHex,
			fiveGTMSI:      append([]byte(nil), u.GUTITMSI...),
			non3gpp:        u.NonThreeGPPAccess,
		},
	}
}

// handleProcsDrained pops the whole queue and hands it to the caller
// via the reply. The pop persists BEFORE the procedures run, so a
// crash mid-drain loses the queue rather than double-running a
// network-initiated procedure — the safe failure mode for
// de-registration.
func (d *Dispatcher) handleProcsDrained(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || len(u.PendingProcs) == 0 {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	procs := next.PendingProcs
	next.PendingProcs = nil
	next.LastEventAt = now
	return fsm.Action{
		Next:  &next,
		Reply: drainReply{supi: u.SUPI, procs: procs},
	}
}
