// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// ErrNotStarted is returned by Arm / Cancel before Start (or after Stop).
var ErrNotStarted = errors.New("scheduler: not started")

// Scheduler is the persistent timer wheel. See doc.go for design.
// Implements fsm.Scheduler and lifecycle.Component.
type Scheduler struct {
	cfg Config

	mu      sync.RWMutex
	started bool

	stopCtx    context.Context
	stopCancel context.CancelFunc
	stopped    chan struct{} // closed when fire-loop manager goroutine exits
}

// New constructs a Scheduler. Start it via lifecycle.Manager.
func New(cfg Config) (*Scheduler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Scheduler{cfg: cfg}, nil
}

// Name implements lifecycle.Component.
func (s *Scheduler) Name() string { return "scheduler" }

// Start spins up the leader-campaign + fire-loop manager goroutine.
// Returns immediately; leadership is acquired asynchronously.
func (s *Scheduler) Start(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("scheduler: Start called twice")
	}
	if s.cfg.Leader.Etcd() == nil {
		return errors.New("scheduler: Leader has not been Started")
	}
	s.stopCtx, s.stopCancel = context.WithCancel(context.Background())
	s.stopped = make(chan struct{})
	s.started = true
	go s.runLeaderLoop()
	return nil
}

// Stop signals the manager goroutine to exit and waits for it.
// Idempotent.
func (s *Scheduler) Stop(_ context.Context) error {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return nil
	}
	s.started = false
	cancel := s.stopCancel
	stopped := s.stopped
	s.mu.Unlock()

	cancel()
	<-stopped
	return nil
}

// Check is a health probe — currently delegates to the leader client,
// since etcd reachability is the only liveness signal the scheduler
// has.
func (s *Scheduler) Check(ctx context.Context) error {
	return s.cfg.Leader.Check(ctx)
}

// Arm persists a timer in etcd. If a timer with the same
// (entityKey, op.ID) already exists it is replaced atomically (the
// old entry is removed from both the byfire and byid spaces). A
// Cancel op (op.Cancel == true) routes through Cancel.
func (s *Scheduler) Arm(ctx context.Context, entityKey string, op fsm.TimerOp) error {
	if !s.isStarted() {
		return ErrNotStarted
	}
	if op.ID == "" {
		return errors.New("scheduler: TimerOp.ID is empty")
	}
	if op.Cancel {
		return s.Cancel(ctx, entityKey, op.ID)
	}
	if op.After <= 0 {
		return fmt.Errorf("scheduler: TimerOp.After must be > 0, got %v", op.After)
	}
	fireAt := time.Now().Add(op.After)
	rec := timerRecord{
		EntityKey:  entityKey,
		TimerID:    op.ID,
		FireAt:     fireAt,
		OnFireType: op.OnFire.Type,
		OnFireData: op.OnFire.Data,
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("scheduler: marshal timer: %w", err)
	}

	cli := s.cfg.Leader.Etcd()
	byfireKey := s.byfireKey(fireAt, entityKey, op.ID)
	byidKey := s.byidKey(entityKey, op.ID)

	rctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()

	// Read the prior byid → byfire pointer if any.
	getResp, err := cli.Get(rctx, byidKey)
	if err != nil {
		return fmt.Errorf("scheduler: GET %q: %w", byidKey, err)
	}
	ops := []clientv3.Op{
		clientv3.OpPut(byfireKey, string(payload)),
		clientv3.OpPut(byidKey, byfireKey),
	}
	if len(getResp.Kvs) > 0 {
		oldByfire := string(getResp.Kvs[0].Value)
		if oldByfire != byfireKey {
			ops = append([]clientv3.Op{clientv3.OpDelete(oldByfire)}, ops...)
		}
	}
	if _, err := cli.Txn(rctx).Then(ops...).Commit(); err != nil {
		return fmt.Errorf("scheduler: TXN arm: %w", err)
	}
	return nil
}

// Cancel removes the timer. Returns nil if it does not exist
// (cancelling an absent timer is a no-op — Handler may emit Cancel
// defensively on every state-leave transition).
func (s *Scheduler) Cancel(ctx context.Context, entityKey, timerID string) error {
	if !s.isStarted() {
		return ErrNotStarted
	}
	if timerID == "" {
		return errors.New("scheduler: timerID is empty")
	}

	cli := s.cfg.Leader.Etcd()
	byidKey := s.byidKey(entityKey, timerID)

	rctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()

	getResp, err := cli.Get(rctx, byidKey)
	if err != nil {
		return fmt.Errorf("scheduler: GET %q: %w", byidKey, err)
	}
	if len(getResp.Kvs) == 0 {
		return nil
	}
	byfireKey := string(getResp.Kvs[0].Value)
	if _, err := cli.Txn(rctx).Then(
		clientv3.OpDelete(byfireKey),
		clientv3.OpDelete(byidKey),
	).Commit(); err != nil {
		return fmt.Errorf("scheduler: TXN cancel: %w", err)
	}
	return nil
}

// --- internals ---

func (s *Scheduler) isStarted() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.started
}

// runLeaderLoop campaigns for leadership in a loop. Each successful
// acquire spawns runFireLoop; on its exit (stopCtx canceled, session
// loss, or unrecoverable error) the lock is released and re-campaign
// begins after LeaderRetry.
func (s *Scheduler) runLeaderLoop() {
	defer close(s.stopped)
	for {
		if err := s.stopCtx.Err(); err != nil {
			return
		}
		lk, err := s.cfg.Leader.Lock(s.stopCtx, s.cfg.Prefix+"leader")
		if err != nil {
			if errors.Is(s.stopCtx.Err(), context.Canceled) {
				return
			}
			s.sleep(s.cfg.LeaderRetry)
			continue
		}
		s.runFireLoop(s.stopCtx)
		// Release uses a fresh, short-deadline context so we don't
		// inherit stopCtx (which is already cancelled by the time we
		// reach here on shutdown). Best-effort: session expiry
		// releases anyway.
		relCtx, cancel := context.WithTimeout(context.Background(), s.cfg.OperationTimeout)
		_ = lk.Release(relCtx)
		cancel()
		if s.stopCtx.Err() != nil {
			return
		}
	}
}

// runFireLoop is the in-leader timer wheel. Returns when stopCtx is
// canceled or the etcd session is lost (signalled via the leader
// client's Session.Done()).
func (s *Scheduler) runFireLoop(ctx context.Context) {
	sess := s.cfg.Leader.Session()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if sess != nil {
			select {
			case <-sess.Done():
				return
			default:
			}
		}
		nextWait := s.firePass(ctx)
		if nextWait > s.cfg.Tick {
			nextWait = s.cfg.Tick
		}
		if nextWait <= 0 {
			continue
		}
		// Sleep until the next-due timer or Tick, whichever is sooner.
		timer := time.NewTimer(nextWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-sessDone(sess):
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// sessDone yields a channel that closes when the session ends; nil
// session yields a nil channel (never selectable).
func sessDone(sess interface{ Done() <-chan struct{} }) <-chan struct{} {
	if sess == nil {
		return nil
	}
	return sess.Done()
}

// firePass scans byfire entries up to now and fires each. Returns the
// time until the next not-yet-due timer (or Tick if none / unknown).
func (s *Scheduler) firePass(ctx context.Context) time.Duration {
	cli := s.cfg.Leader.Etcd()
	if cli == nil {
		return s.cfg.Tick
	}
	byfirePrefix := s.cfg.Prefix + "byfire/"
	rctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()
	// DUE-ONLY, PAGINATED range.
	//
	// The previous form asked for the whole byfire prefix and relied on
	// breaking out of the loop at the first future entry. That bounds
	// the ITERATION and not the TRANSFER: etcd has already serialised
	// and shipped every armed timer in the NF before the loop runs. The
	// old comment said to revisit past ~10k timers per pod; the real
	// population is one supervision timer per registered UE, so a
	// single AMF pod crosses that on its first thousand subscribers and
	// the scan then runs every Tick, forever.
	//
	// Keys are unix-nanoseconds zero-padded to 20 digits, so "due" is
	// exactly the range [prefix, prefix+now]: etcd does the filtering
	// and ships only what is actually ready. WithLimit then caps one
	// pass, and a full page simply means the next pass starts
	// immediately — catching up in bounded bites rather than one
	// unbounded gulp.
	now := time.Now()
	dueEnd := s.byfireBound(now)
	resp, err := cli.Get(rctx, byfirePrefix,
		clientv3.WithRange(dueEnd),
		clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend),
		clientv3.WithLimit(int64(s.cfg.MaxFirePerPass)))
	if err != nil {
		return s.cfg.Tick
	}
	// Nothing due: sleep to the next deadline, found with a ONE-KEY
	// lookahead rather than by scanning the future.
	if len(resp.Kvs) == 0 {
		return s.nextDeadlineWait(rctx, cli, byfirePrefix, now)
	}
	for _, kv := range resp.Kvs {
		rec, err := decodeTimer(kv.Value)
		if err != nil {
			// Malformed record — delete it so we don't loop forever.
			_, _ = cli.Delete(rctx, string(kv.Key))
			continue
		}
		s.fireOne(ctx, cli, kv, rec)
	}
	// A full page means there is more already due. Come straight back
	// rather than sleeping a Tick with a backlog standing.
	if resp.More || len(resp.Kvs) >= s.cfg.MaxFirePerPass {
		return 0
	}
	return s.nextDeadlineWait(rctx, cli, byfirePrefix, time.Now())
}

// byfireBound is the exclusive upper key of the "due at or before t"
// range — the same 20-digit zero-padded nanosecond encoding byfireKey
// uses, with no entity suffix, so it sorts at or before every key
// stamped later than t.
func (s *Scheduler) byfireBound(t time.Time) string {
	return fmt.Sprintf("%sbyfire/%020d0", s.cfg.Prefix, t.UnixNano())
}

// nextDeadlineWait asks for the SINGLE earliest not-yet-due timer and
// returns how long to sleep for it.
//
// One key, not a scan: the point of the due-only range above is that
// the future is never transferred, and computing the next wake-up
// must not quietly undo that. Any failure falls back to Tick, which
// costs one extra poll and never a missed timer.
func (s *Scheduler) nextDeadlineWait(ctx context.Context, cli *clientv3.Client,
	byfirePrefix string, now time.Time) time.Duration {

	resp, err := cli.Get(ctx, s.byfireBound(now), clientv3.WithLimit(1),
		clientv3.WithRange(clientv3.GetPrefixRangeEnd(byfirePrefix)),
		clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend))
	if err != nil || len(resp.Kvs) == 0 {
		return s.cfg.Tick
	}
	rec, err := decodeTimer(resp.Kvs[0].Value)
	if err != nil {
		return s.cfg.Tick
	}
	if w := time.Until(rec.FireAt); w > 0 {
		return w
	}
	return 0
}

// fireOne atomically deletes the byfire entry (CAS on ModRevision so
// a concurrent leader stepping in doesn't double-fire), then deletes
// the byid pointer, then invokes OnFire under a bounded context.
func (s *Scheduler) fireOne(ctx context.Context, cli *clientv3.Client, kv *mvccpb.KeyValue, rec timerRecord) {
	byfireKey := string(kv.Key)
	byidKey := s.byidKey(rec.EntityKey, rec.TimerID)
	rctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()
	resp, err := cli.Txn(rctx).
		If(clientv3.Compare(clientv3.ModRevision(byfireKey), "=", kv.ModRevision)).
		Then(clientv3.OpDelete(byfireKey), clientv3.OpDelete(byidKey)).
		Commit()
	if err != nil || !resp.Succeeded {
		// Someone else claimed it (peer leader after a stepdown blip)
		// — let them fire it.
		return
	}
	fctx, fcancel := context.WithTimeout(ctx, s.cfg.FireTimeout)
	defer fcancel()
	s.cfg.OnFire(fctx, rec.EntityKey, fsm.Event{
		Type: rec.OnFireType,
		Data: rec.OnFireData,
	})
}

func (s *Scheduler) sleep(d time.Duration) {
	t := time.NewTimer(d)
	select {
	case <-s.stopCtx.Done():
		t.Stop()
	case <-t.C:
	}
}

// --- key encoding ---

// byfireKey builds the lexicographically-sortable etcd key.
// fireNs is unix-nanoseconds zero-padded to 20 digits (room for ~year
// 2554 before overflowing int64 nanoseconds, well past relevance).
// entityKey and timerID are URL-style escaped so '/' inside them does
// not break the prefix layout.
func (s *Scheduler) byfireKey(fireAt time.Time, entityKey, timerID string) string {
	return fmt.Sprintf("%sbyfire/%020d/%s/%s",
		s.cfg.Prefix, fireAt.UnixNano(),
		escape(entityKey), escape(timerID))
}

func (s *Scheduler) byidKey(entityKey, timerID string) string {
	return fmt.Sprintf("%sbyid/%s/%s",
		s.cfg.Prefix, escape(entityKey), escape(timerID))
}

// escape replaces '/' with '%2F' so it cannot create false path
// segments. Other chars passed through verbatim — etcd keys are
// arbitrary bytes.
func escape(s string) string {
	return strings.ReplaceAll(s, "/", "%2F")
}

// --- envelope ---

// timerRecord is what we store at each byfire key.
type timerRecord struct {
	EntityKey  string         `json:"entity"`
	TimerID    string         `json:"id"`
	FireAt     time.Time      `json:"fireAt"`
	OnFireType int            `json:"onFireType"`
	OnFireData map[string]any `json:"onFireData,omitempty"`
}

func decodeTimer(b []byte) (timerRecord, error) {
	var r timerRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	return r, nil
}
