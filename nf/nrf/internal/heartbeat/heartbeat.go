// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package heartbeat implements the NRF's NF Heart-Beat supervision
// (TS 29.510 §5.2.2.3.2): granting the heart-beat interval on
// registration, arming a per-instance expiry timer on the persistent
// scheduler, and flipping stale profiles to SUSPENDED so they "can no
// longer be discovered by other NFs via the NFDiscovery service".
//
// Postgres is the source of truth (last_heartbeat_at, nf_status); the
// etcd timer is only the wake-up. HandleFire therefore re-checks
// staleness against the DB before suspending, which makes it
// idempotent and safe against a timer firing after a heartbeat
// already landed.
package heartbeat

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/store"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// TimerID is the scheduler timer identity for the per-NF-instance
// expiry timer. Arm with the same (entityKey, TimerID) replaces the
// previous timer atomically, so every heartbeat re-arm is one call.
const TimerID = "hb-expiry"

// Sane bounds on a consumer-proposed heartBeatTimer
// (TS 29.510 §6.1.6.2.2: "If the proposed heartbeat time is acceptable
// by the NRF based on the local configuration, it shall use the same
// value as in the registration request; otherwise the NRF shall
// override the value using a preconfigured value"). Anything outside
// [1s, 1h] is overridden with the preconfigured default.
const (
	minGrantSeconds = 1
	maxGrantSeconds = 3600
)

// Scheduler is the subset of *scheduler.Scheduler the supervisor
// needs. Narrowed to an interface for tests.
type Scheduler interface {
	Arm(ctx context.Context, entityKey string, op fsm.TimerOp) error
	Cancel(ctx context.Context, entityKey, timerID string) error
}

// NotifyFunc lets the SBI layer hook NFStatusNotify delivery for
// supervision-driven status changes ("The NRF notifies NFs subscribed
// to receiving notifications of changes of the NF Profile that the NF
// status has been changed to SUSPENDED", TS 29.510 §5.2.2.3.2).
type NotifyFunc func(id uuid.UUID)

// Supervisor owns heart-beat interval granting and expiry
// supervision. Safe for concurrent use.
type Supervisor struct {
	store          *store.Postgres
	logger         *slog.Logger
	defaultSeconds int

	mu       sync.RWMutex
	sched    Scheduler
	onChange NotifyFunc
}

// New constructs a Supervisor. defaultSeconds <= 0 falls back to
// timers.NFHeartbeatDefault. The scheduler is attached later (it
// depends on the leader client, which is optional) — until then the
// supervisor still grants intervals but arms no timers.
func New(st *store.Postgres, defaultSeconds int, logger *slog.Logger) *Supervisor {
	if defaultSeconds <= 0 {
		defaultSeconds = int(timers.NFHeartbeatDefault / time.Second)
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Supervisor{store: st, logger: logger, defaultSeconds: defaultSeconds}
}

// AttachScheduler wires the persistent timer wheel. Call before the
// lifecycle starts serving SBI traffic.
func (s *Supervisor) AttachScheduler(sched Scheduler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sched = sched
}

// SetOnStatusChange registers the NFStatusNotify hook invoked after a
// supervision-driven SUSPENDED flip.
func (s *Supervisor) SetOnStatusChange(fn NotifyFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = fn
}

func (s *Supervisor) scheduler() Scheduler {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sched
}

func (s *Supervisor) notifyChange(id uuid.UUID) {
	s.mu.RLock()
	fn := s.onChange
	s.mu.RUnlock()
	if fn != nil {
		fn(id)
	}
}

// Grant decides the heart-beat interval returned to the NF Service
// Consumer "as a result of a successful registration"
// (TS 29.510 §5.2.2.3.2). A proposed value within sane bounds is
// accepted verbatim; anything else is overridden with the NRF's
// preconfigured value (TS 29.510 §6.1.6.2.2).
func (s *Supervisor) Grant(proposed *int) int {
	if proposed != nil && *proposed >= minGrantSeconds && *proposed <= maxGrantSeconds {
		return *proposed
	}
	return s.defaultSeconds
}

// DefaultSeconds exposes the preconfigured interval (used when a
// stored profile predates interval granting and has NULL
// heart_beat_timer).
func (s *Supervisor) DefaultSeconds() int { return s.defaultSeconds }

// Deadline is the supervision expiry for one granted interval:
// "a configurable amount of time (longer than the heart-beat
// interval)" (TS 29.510 §5.2.2.3.2) — MissFactor missed heart-beats.
func (s *Supervisor) Deadline(grantedSeconds int) time.Duration {
	if grantedSeconds <= 0 {
		grantedSeconds = s.defaultSeconds
	}
	return time.Duration(grantedSeconds*timers.NFHeartbeatMissFactor) * time.Second
}

// Rearm (re-)arms the expiry timer for one NF instance. Called on
// register and on every heartbeat PATCH; Arm with the same
// (entityKey, TimerID) atomically replaces the previous timer.
// Best-effort: supervision must not fail the SBI operation, so errors
// are logged, not returned. No-op when no scheduler is attached.
func (s *Supervisor) Rearm(ctx context.Context, id uuid.UUID, grantedSeconds int) {
	sched := s.scheduler()
	if sched == nil {
		return
	}
	op := fsm.TimerOp{ID: TimerID, After: s.Deadline(grantedSeconds)}
	if err := sched.Arm(ctx, id.String(), op); err != nil {
		s.logger.Warn("nrf: arm heartbeat expiry failed", "nfInstanceId", id, "err", err)
	}
}

// CancelTimer drops the expiry timer on explicit deregistration
// (TS 29.510 §5.2.2.4.2). Best-effort, like Rearm.
func (s *Supervisor) CancelTimer(ctx context.Context, id uuid.UUID) {
	sched := s.scheduler()
	if sched == nil {
		return
	}
	if err := sched.Cancel(ctx, id.String(), TimerID); err != nil {
		s.logger.Warn("nrf: cancel heartbeat expiry failed", "nfInstanceId", id, "err", err)
	}
}

// HandleFire is the scheduler OnFire callback. entityKey is the
// nfInstanceId. The DB decides: the profile is suspended only if
// last_heartbeat_at is genuinely older than the supervision deadline
// (guards against stale fires racing a just-landed heartbeat). If the
// profile turns out to be fresh, the timer is re-armed for the
// remaining window.
func (s *Supervisor) HandleFire(ctx context.Context, entityKey string, _ fsm.Event) {
	id, err := uuid.Parse(entityKey)
	if err != nil {
		s.logger.Error("nrf: heartbeat expiry for non-uuid entity", "entityKey", entityKey, "err", err)
		return
	}

	suspended, err := s.store.SuspendIfStale(ctx, id, timers.NFHeartbeatMissFactor, s.defaultSeconds)
	if err != nil {
		s.logger.Error("nrf: suspend check failed", "nfInstanceId", id, "err", err)
		return
	}
	if suspended {
		// TS 29.510 §5.2.2.3.2: "the NRF changes the status of the NF
		// to SUSPENDED and considers that the NF and its services can
		// no longer be discovered by other NFs via the NFDiscovery
		// service." No re-arm: the timer returns with the next
		// heartbeat or re-registration.
		s.logger.Warn("nrf: NF heart-beat expired — profile SUSPENDED", "nfInstanceId", id)
		s.notifyChange(id)
		return
	}

	// Not suspended: deregistered meanwhile, already SUSPENDED, or a
	// heartbeat landed after this timer was armed. In the fresh case
	// the PATCH handler normally re-armed already, but Arm is
	// idempotent-by-replace, so re-arm defensively for the remaining
	// window.
	meta, err := s.store.HeartbeatMeta(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.logger.Error("nrf: heartbeat meta load failed", "nfInstanceId", id, "err", err)
		}
		return
	}
	if meta.Status == "SUSPENDED" {
		return
	}
	granted := s.defaultSeconds
	if meta.IntervalSeconds != nil {
		granted = *meta.IntervalSeconds
	}
	remaining := time.Until(meta.LastHeartbeatAt.Add(s.Deadline(granted)))
	if remaining < time.Second {
		remaining = time.Second
	}
	sched := s.scheduler()
	if sched == nil {
		return
	}
	op := fsm.TimerOp{ID: TimerID, After: remaining}
	if err := sched.Arm(ctx, id.String(), op); err != nil {
		s.logger.Warn("nrf: re-arm heartbeat expiry failed", "nfInstanceId", id, "err", err)
	}
}
