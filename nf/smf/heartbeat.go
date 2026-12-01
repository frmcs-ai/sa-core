// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// eventPFCPHeartbeatDue is the scheduler event type for the PFCP
// heartbeat fire. The etcd scheduler prefix is shared with the
// SM-context timers (server.EventT3591Expired / EventT3592Expired,
// values 1..2) — heartbeat events start at 1000 to keep the shared
// numbering space collision-free.
const eventPFCPHeartbeatDue = 1000

// timerPFCPHeartbeat is the persistent timer ID; unique per
// entityKey (the UPF peer).
const timerPFCPHeartbeat = "PFCP-HB"

// n4Association is the narrow internal/n4.Client surface the
// heartbeat supervisor drives.
type n4Association interface {
	// Check sends a PFCP Heartbeat Request (TS 29.244 §6.2.2) and,
	// via the client's TS 29.244 §6.4 transport loop, retransmits it
	// up to timers.NPFCPRetries times spaced timers.TPFCPRetransmit
	// apart before returning an error.
	Check(ctx context.Context) error
	AssociationUp() bool
	MarkAssociationDown()
	Reassociate(ctx context.Context) error
	// PeerRecoveryTimeStamp is the UPF's most recently observed
	// Recovery Time Stamp (TS 29.244 §8.2.65 — "the UTC time when
	// the PFCP entity started"), carried as a mandatory IE in every
	// Heartbeat Response (§7.4.2.2) and in the Association Setup
	// Response (§7.4.4.2). 0 before any response arrived.
	PeerRecoveryTimeStamp() uint32
}

// assocStore is the narrow platform/state surface the supervisor
// persists its association-scoped state on — the UPF's last-known
// Recovery Time Stamp must survive pod restarts and leader takeovers,
// exactly like the heartbeat timer itself (which lives in etcd).
type assocStore interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
}

// sessionRestorer re-creates this SMF's PFCP sessions on the UPF from
// the UDSF-held SM contexts (server.Handlers.RestoreN4Sessions).
type sessionRestorer interface {
	RestoreN4Sessions(ctx context.Context) error
}

// psaRestorer adapts a local PSA's restart-recovery
// (server.Handlers.RestoreLocalPSASessions, keyed by the PSA's N4
// endpoint) to the sessionRestorer surface the heartbeat supervisor
// drives — the ULCL second-anchor analogue of the anchor's restore.
type psaRestorer struct {
	h interface {
		RestoreLocalPSASessions(ctx context.Context, psaN4Addr string) error
	}
	addr string
}

func (r *psaRestorer) RestoreN4Sessions(ctx context.Context) error {
	return r.h.RestoreLocalPSASessions(ctx, r.addr)
}

// UDSF realm/storage for the association records.
const (
	assocRealm   = "smf"
	assocStorage = "n4-associations"
)

// assocRecord is the durable per-UPF association state.
type assocRecord struct {
	// RecoveryTimeStamp is the UPF's last-known Recovery Time Stamp
	// (TS 29.244 §8.2.65, NTP-era seconds).
	RecoveryTimeStamp uint32 `json:"recoveryTimeStamp"`
}

// timerArmer is the scheduler surface the supervisor needs.
type timerArmer interface {
	Arm(ctx context.Context, entityKey string, op fsm.TimerOp) error
}

// pfcpSupervisor supervises the PFCP association with the UPF via
// the heartbeat procedure (TS 29.244 §6.2.2). The timer is armed on
// the etcd-backed persistent scheduler — association supervision is
// durable state: it survives pod restarts, and on leader takeover an
// overdue heartbeat fires immediately on the new leader.
//
// Each fire sends one Heartbeat Request; the n4 client's TS 29.244
// §6.4 reliable-delivery loop retransmits it NPFCPRetries times
// spaced TPFCPRetransmit apart, so a Check error here means the peer
// stayed silent through the full retry budget — the association is
// declared down. The timer is re-armed on every fire regardless, so
// a recovered UPF is re-associated (TS 29.244 §6.2.6) on a later
// fire instead of staying dead forever.
type pfcpSupervisor struct {
	sched timerArmer
	n4c   n4Association
	// peer identifies the supervised UPF — the scheduler entityKey.
	// The n4 client addresses its single UPF by N4 endpoint, so that
	// is the association's identity here.
	peer string
	log  *slog.Logger

	// Optional UPF-restart recovery (TS 29.244 §8.2.65): st persists
	// the peer's last-known Recovery Time Stamp per association;
	// restorer re-creates the lost PFCP sessions from UDSF SM
	// contexts. Both nil ⇒ heartbeat-only supervision (legacy).
	st       assocStore
	restorer sessionRestorer
}

func newPFCPSupervisor(sched timerArmer, n4c n4Association, peer string, log *slog.Logger) *pfcpSupervisor {
	if log == nil {
		log = slog.Default()
	}
	return &pfcpSupervisor{sched: sched, n4c: n4c, peer: peer, log: log}
}

// WithRecovery enables UPF-restart detection + session restoration.
// Returns the receiver for chaining.
func (s *pfcpSupervisor) WithRecovery(st assocStore, restorer sessionRestorer) *pfcpSupervisor {
	s.st = st
	s.restorer = restorer
	return s
}

// Name implements lifecycle.Component. Includes the supervised peer —
// one supervisor per UPF (anchor + local PSAs) registers on the same
// lifecycle manager, whose component names must be unique.
func (s *pfcpSupervisor) Name() string { return "n4-heartbeat[" + s.peer + "]" }

// Start arms the first heartbeat. Arm is an upsert: if a previous
// pod's timer is still pending in etcd it is replaced, not
// duplicated.
func (s *pfcpSupervisor) Start(ctx context.Context) error { return s.arm(ctx) }

// Stop leaves the timer in etcd on purpose — the association outlives
// this pod, and the next replica (or the surviving leader) keeps
// supervising it.
func (s *pfcpSupervisor) Stop(context.Context) error { return nil }

// arm schedules the next heartbeat at timers.TPFCPHeartbeat.
func (s *pfcpSupervisor) arm(ctx context.Context) error {
	return s.sched.Arm(ctx, s.peer, fsm.TimerOp{
		ID:     timerPFCPHeartbeat,
		After:  timers.TPFCPHeartbeat,
		OnFire: fsm.Event{Type: eventPFCPHeartbeatDue},
	})
}

// onFire is routed from scheduler.Config.OnFire for
// eventPFCPHeartbeatDue.
func (s *pfcpSupervisor) onFire(ctx context.Context) {
	switch {
	case !s.n4c.AssociationUp():
		// Association previously declared down — try to re-establish
		// it (TS 29.244 §6.2.6.2 Association Setup, CP-initiated)
		// instead of heartbeating a dead peer.
		if err := s.n4c.Reassociate(ctx); err != nil {
			s.log.Warn("smf: PFCP re-association attempt failed", "upf", s.peer, "err", err)
		} else {
			s.log.Info("smf: PFCP association re-established", "upf", s.peer)
			// A peer that came back from unreachable may well have
			// restarted — the Association Setup Response carried its
			// Recovery Time Stamp; compare it now.
			s.checkPeerRestart(ctx)
		}
	default:
		if err := s.n4c.Check(ctx); err != nil {
			// The §6.4 retry budget (NPFCPRetries × TPFCPRetransmit)
			// is exhausted — declare the association down.
			s.log.Error("smf: PFCP heartbeat exhausted retries — association down (TS 29.244 §6.2.2)",
				"upf", s.peer, "err", err)
			s.n4c.MarkAssociationDown()
		} else {
			// Heartbeat answered — the mandatory Recovery Time Stamp
			// in the response (§7.4.2.2) reveals a silent restart.
			s.checkPeerRestart(ctx)
		}
	}
	if err := s.arm(ctx); err != nil {
		s.log.Error("smf: re-arm PFCP heartbeat", "upf", s.peer, "err", err)
	}
}

// checkPeerRestart compares the UPF's observed Recovery Time Stamp
// against the durable last-known value for this association
// (TS 29.244 §8.2.65: the value is the peer's start time — it changes
// if and only if the peer restarted). On a NEWER value the UPF has
// restarted and lost every PFCP session: the supervisor re-runs
// Association Setup (§6.2.6.2 — a fresh association on the restarted
// peer) and re-creates the sessions this SMF owns from their UDSF SM
// contexts. The new time stamp is persisted only after a fully
// successful restoration so a partial failure is retried on the next
// heartbeat fire.
func (s *pfcpSupervisor) checkPeerRestart(ctx context.Context) {
	if s.st == nil {
		return // recovery not wired — heartbeat-only supervision
	}
	observed := s.n4c.PeerRecoveryTimeStamp()
	if observed == 0 {
		return // no Recovery Time Stamp seen yet
	}

	var known uint32
	rec, err := s.st.GetRecord(ctx, assocRealm, assocStorage, s.peer)
	switch {
	case err == nil:
		var ar assocRecord
		if jerr := json.Unmarshal(rec.Body, &ar); jerr != nil {
			s.log.Error("smf: decode n4 association record", "upf", s.peer, "err", jerr)
			return
		}
		known = ar.RecoveryTimeStamp
	case errors.Is(err, state.ErrNotFound):
		// First observation of this peer — persist and done.
		s.persistPeerRecovery(ctx, observed)
		return
	default:
		s.log.Error("smf: read n4 association record", "upf", s.peer, "err", err)
		return
	}

	if observed <= known {
		return // unchanged (or stale duplicate) — peer did not restart
	}

	s.log.Warn("smf: UPF restart detected — Recovery Time Stamp advanced; re-establishing association and sessions (TS 29.244 §8.2.65)",
		"upf", s.peer, "known", known, "observed", observed)

	// The restarted UPF lost the association state too — set it up
	// fresh (§6.2.6.2) before re-creating sessions on it.
	if err := s.n4c.Reassociate(ctx); err != nil {
		s.log.Error("smf: post-restart association setup failed", "upf", s.peer, "err", err)
		return // known stamp untouched — retried on the next fire
	}
	if s.restorer != nil {
		if err := s.restorer.RestoreN4Sessions(ctx); err != nil {
			s.log.Error("smf: session restoration after UPF restart incomplete — will retry",
				"upf", s.peer, "err", err)
			return // known stamp untouched — retried on the next fire
		}
	}
	s.persistPeerRecovery(ctx, observed)
	s.log.Info("smf: UPF restart recovery complete", "upf", s.peer, "recoveryTimeStamp", observed)
}

// persistPeerRecovery writes the association's last-known Recovery
// Time Stamp to the UDSF.
func (s *pfcpSupervisor) persistPeerRecovery(ctx context.Context, ts uint32) {
	raw, err := json.Marshal(assocRecord{RecoveryTimeStamp: ts})
	if err != nil {
		s.log.Error("smf: encode n4 association record", "upf", s.peer, "err", err)
		return
	}
	if err := s.st.PutRecord(ctx, assocRealm, assocStorage, s.peer, state.Record{
		Body:        raw,
		ContentType: "application/json",
	}); err != nil {
		s.log.Error("smf: persist n4 association record", "upf", s.peer, "err", err)
	}
}
