// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package membership

import (
	"context"
	"errors"
	"fmt"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"log/slog"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
)

// DefaultShards mirrors timerwheel.DefaultShards. It is repeated rather
// than imported so this package stays usable by anything that shards,
// not only by the wheel.
const DefaultShards = 64

// registerTimeout caps the etcd Put that registers this member.
var registerTimeout = config.OperatorDuration("MEMBERSHIP_REGISTER_TIMEOUT")

// Config wires a Set.
type Config struct {
	// Client is a STARTED platform/leader.Client. Its session lease is
	// what the registration hangs off, which is deliberate: leadership
	// and membership then expire together, so an instance cannot be
	// "not a leader but still a shard owner" after losing etcd.
	Client *leader.Client

	// Prefix namespaces this set, e.g. "/mmt/membership/smf". Members
	// of different NFs must not share one.
	Prefix string

	// ID identifies this instance — the pod name. It must be stable
	// for the life of the process and unique in the set; two instances
	// sharing an ID would each believe they own the other's shards.
	ID string

	// Shards defaults to DefaultShards. Every member of a set MUST
	// configure the same value, or they compute different maps.
	Shards int

	Logger *slog.Logger
}

// Set tracks the live members of one NF and maps shards onto them.
//
// It satisfies lifecycle.Component and timerwheel.Owner.
type Set struct {
	cfg Config
	log *slog.Logger

	// view is swapped wholesale on every membership change, so Owns —
	// which is on the timer FIRE path — is a pointer load and a slice
	// index, with no lock and no allocation.
	view atomic.Pointer[view]

	mu       sync.Mutex
	started  bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	onChange []func(context.Context)
}

type view struct {
	members []string
	owned   []bool

	// epoch increases on every change to this instance's shard map.
	// It is what lets the timer wheel tell "nothing has been
	// reassigned since I armed this" from "the map moved and a peer
	// may now hold it" — see timerwheel.EpochOwner. Purely local:
	// never compared across instances.
	epoch uint64
}

// New constructs a Set. Start registers and begins watching.
func New(cfg Config) (*Set, error) {
	if cfg.Client == nil {
		return nil, errors.New("membership: Client is required")
	}
	if strings.TrimSpace(cfg.Prefix) == "" {
		return nil, errors.New("membership: Prefix is required")
	}
	if strings.TrimSpace(cfg.ID) == "" {
		return nil, errors.New("membership: ID is required")
	}
	if cfg.Shards <= 0 {
		cfg.Shards = DefaultShards
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Set{cfg: cfg, log: cfg.Logger}
	// Until Start succeeds this instance is not a member of anything,
	// and an empty view owns nothing. Starting from "owns everything"
	// would make the window between process start and registration the
	// most dangerous moment in the pod's life.
	s.view.Store(&view{owned: make([]bool, cfg.Shards)})
	return s, nil
}

// Name implements lifecycle.Component.
func (s *Set) Name() string { return "membership" }

// OnChange registers a callback invoked after every recomputation of
// the shard map, including the first one at Start.
//
// Callbacks run on the watch goroutine, serialised, so a slow one
// delays the next membership event. For the timer wheel the callback is
// Recover, which is a store list — bounded, and correct to serialise:
// two overlapping recoveries would race on the same heaps.
func (s *Set) OnChange(fn func(context.Context)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = append(s.onChange, fn)
}

func (s *Set) key(id string) string { return path.Join(s.cfg.Prefix, id) }

// Start registers this instance under Prefix against the leader
// session's lease, takes a first snapshot of the set, and watches for
// changes until Stop.
func (s *Set) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("membership: Start called twice")
	}
	s.mu.Unlock()

	cli := s.cfg.Client.Etcd()
	sess := s.cfg.Client.Session()
	if cli == nil || sess == nil {
		return errors.New("membership: leader.Client is not started")
	}

	if err := s.register(ctx, cli, sess); err != nil {
		return err
	}

	// Snapshot BEFORE the watch starts, from the same revision the
	// watch resumes at. Watching first and snapshotting after would
	// leave a gap in which a member join is in neither.
	resp, err := cli.Get(ctx, s.cfg.Prefix+"/", clientv3.WithPrefix())
	if err != nil {
		return fmt.Errorf("membership: initial snapshot: %w", err)
	}
	s.apply(ctx, membersFrom(resp.Kvs))

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.mu.Lock()
	s.started, s.cancel = true, cancel
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.watch(runCtx, cli, resp.Header.Revision+1)
	}()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.watchSession(runCtx, sess)
	}()

	s.log.Info("membership: started", "prefix", s.cfg.Prefix,
		"id", s.cfg.ID, "shards", s.cfg.Shards, "members", len(s.Members()))
	return nil
}

// register writes this member's key with the session lease attached, so
// it disappears on its own when the process dies or is partitioned.
func (s *Set) register(ctx context.Context, cli *clientv3.Client, sess interface{ Lease() clientv3.LeaseID }) error {
	putCtx, cancel := context.WithTimeout(ctx, registerTimeout)
	defer cancel()
	if _, err := cli.Put(putCtx, s.key(s.cfg.ID), "", clientv3.WithLease(sess.Lease())); err != nil {
		return fmt.Errorf("membership: register %s: %w", s.cfg.ID, err)
	}
	return nil
}

// Stop deregisters and halts the watch. Idempotent.
//
// The explicit delete is an optimisation, not the correctness
// mechanism: the lease removes the key anyway. Deleting makes a
// graceful shutdown hand the shards over in milliseconds instead of
// waiting out the lease TTL.
func (s *Set) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return nil
	}
	s.started = false
	cancel := s.cancel
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if cli := s.cfg.Client.Etcd(); cli != nil {
		delCtx, c := context.WithTimeout(context.WithoutCancel(ctx), registerTimeout)
		defer c()
		if _, err := cli.Delete(delCtx, s.key(s.cfg.ID)); err != nil {
			s.log.Warn("membership: deregister", "err", err)
		}
	}
	s.wg.Wait()
	// Monotonic across the reset: a restarted Set must not hand out an
	// epoch a still-armed timer could match.
	epoch := uint64(0)
	if v := s.view.Load(); v != nil {
		epoch = v.epoch
	}
	s.view.Store(&view{owned: make([]bool, s.cfg.Shards), epoch: epoch + 1})
	return nil
}

// Check implements the health-registry contract: this instance is a
// member of its own set. Suitable as a CRITICAL check — an NF that owns
// no shards is not doing its job — but only where the NF's work is
// actually sharded.
func (s *Set) Check(context.Context) error {
	for _, m := range s.Members() {
		if m == s.cfg.ID {
			return nil
		}
	}
	return errors.New("membership: this instance is not registered in its set")
}

// Owns implements timerwheel.Owner.
//
// Out-of-range shard indices return false rather than panicking: a
// misconfigured Shards on one member must degrade to "fires nothing",
// which is recoverable, and not to a crash loop.
func (s *Set) Owns(shard int) bool {
	v := s.view.Load()
	if v == nil || shard < 0 || shard >= len(v.owned) {
		return false
	}
	return v.owned[shard]
}

// Epoch implements timerwheel.EpochOwner: a counter bumped on every
// change to this instance's shard map.
//
// Bumped on CHANGE, not on every apply, so a watch reconnect that
// re-reads the same members leaves it alone. Bumping there would look
// like a reassignment and would needlessly strand every timer this
// instance armed for a shard it does not own.
func (s *Set) Epoch() uint64 {
	v := s.view.Load()
	if v == nil {
		return 0
	}
	return v.epoch
}

// Members returns the current member IDs, sorted.
func (s *Set) Members() []string {
	v := s.view.Load()
	if v == nil {
		return nil
	}
	return append([]string(nil), v.members...)
}

// OwnedShards reports how many shards this instance holds — for the
// saturation report and for tests.
func (s *Set) OwnedShards() int {
	v := s.view.Load()
	if v == nil {
		return 0
	}
	n := 0
	for _, o := range v.owned {
		if o {
			n++
		}
	}
	return n
}

func (s *Set) watch(ctx context.Context, cli *clientv3.Client, from int64) {
	ch := cli.Watch(ctx, s.cfg.Prefix+"/", clientv3.WithPrefix(), clientv3.WithRev(from))
	for {
		select {
		case <-ctx.Done():
			return
		case wr, ok := <-ch:
			if !ok {
				// The watch channel closed under us — etcd went away or
				// compacted past our revision. Re-snapshot rather than
				// resume: a resumed watch from a compacted revision
				// silently delivers nothing, which would freeze this
				// instance's view of the set at whatever it last saw.
				if ctx.Err() != nil {
					return
				}
				s.log.Warn("membership: watch closed, re-snapshotting")
				from = s.resnapshot(ctx, cli)
				ch = cli.Watch(ctx, s.cfg.Prefix+"/", clientv3.WithPrefix(), clientv3.WithRev(from))
				continue
			}
			if err := wr.Err(); err != nil {
				s.log.Warn("membership: watch error", "err", err)
				continue
			}
			if len(wr.Events) == 0 {
				continue
			}
			// Any event in the prefix changes the set; re-read it whole
			// rather than applying deltas. The set is tens of keys, and
			// a delta-application bug is a silent ownership split.
			from = s.resnapshot(ctx, cli)
		}
	}
}

// resnapshot re-reads the whole prefix and applies it, returning the
// revision to watch from next. On failure it leaves the view alone and
// returns the same revision — a transient etcd error must not be read
// as "the set is empty", which would drop every shard.
func (s *Set) resnapshot(ctx context.Context, cli *clientv3.Client) int64 {
	getCtx, cancel := context.WithTimeout(ctx, registerTimeout)
	defer cancel()
	resp, err := cli.Get(getCtx, s.cfg.Prefix+"/", clientv3.WithPrefix())
	if err != nil {
		s.log.Warn("membership: snapshot", "err", err)
		return 0
	}
	s.apply(ctx, membersFrom(resp.Kvs))
	return resp.Header.Revision + 1
}

// watchSession fails ownership closed when the lease backing this
// member's registration expires. See the package doc: the pod is alive,
// etcd is unreachable from it, and a peer has already taken its shards.
func (s *Set) watchSession(ctx context.Context, sess interface{ Done() <-chan struct{} }) {
	select {
	case <-ctx.Done():
		return
	case <-sess.Done():
		s.log.Error("membership: session lease lost — dropping all shard ownership")
		// Bump the epoch too. Peers have by now taken these shards, so
		// timers this instance armed for shards it does not own must
		// stop firing here as well — losing ownership is exactly the
		// reassignment the epoch exists to signal.
		epoch := uint64(0)
		if v := s.view.Load(); v != nil {
			epoch = v.epoch
		}
		s.view.Store(&view{owned: make([]bool, s.cfg.Shards), epoch: epoch + 1})
	}
}

// membersFrom turns the raw prefix listing into member IDs. Keys are
// Prefix/<id>, so the ID is the last path element — a nested key (which
// nothing writes today) would otherwise register as a phantom member
// and take a share of the shards nobody serves.
func membersFrom(kvs []*mvccpb.KeyValue) []string {
	out := make([]string, 0, len(kvs))
	for _, kv := range kvs {
		id := path.Base(string(kv.Key))
		if id != "" && id != "." && id != "/" {
			out = append(out, id)
		}
	}
	return out
}

func (s *Set) apply(ctx context.Context, members []string) {
	sort.Strings(members)
	owned := make([]bool, s.cfg.Shards)
	for i := 0; i < s.cfg.Shards; i++ {
		owned[i] = ownerOf(members, i) == s.cfg.ID
	}
	prev := s.view.Load()
	unchanged := prev != nil && sameMembers(prev.members, members)
	epoch := uint64(0)
	if prev != nil {
		epoch = prev.epoch
	}
	if !unchanged {
		epoch++
	}
	s.view.Store(&view{members: members, owned: owned, epoch: epoch})

	if unchanged {
		return
	}
	n := 0
	for _, o := range owned {
		if o {
			n++
		}
	}
	s.log.Info("membership: set changed", "members", members, "ownedShards", n)

	s.mu.Lock()
	cbs := make([]func(context.Context), len(s.onChange))
	copy(cbs, s.onChange)
	s.mu.Unlock()
	for _, fn := range cbs {
		fn(ctx)
	}
}

func sameMembers(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
