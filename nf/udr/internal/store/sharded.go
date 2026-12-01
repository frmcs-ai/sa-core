// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Sharded fans the UDR's per-SUPI operations across independent
// Postgres backends, one per SUPI RANGE.
//
// # WHY THE UDR HAS TO SHARD AT ALL
//
// The UDR holds provisioned subscription data: read-mostly, changed at
// provisioning time, one row per subscriber. At 500M subscribers that
// is 500M rows in one relational primary — and unlike the UE-context
// load, which moved to the UDSF, this data genuinely IS relational and
// genuinely IS the operator's system of record.
//
// The pressure is not write rate; it is SIZE and BLAST RADIUS. One
// primary holding every subscriber means one primary whose loss is a
// total-network outage, one backup window sized for the whole estate,
// one schema migration that touches 500M rows at once, and one instance
// whose working set no cache fits.
//
// # WHY RANGE AND NOT HASH
//
// Hashing spreads perfectly and is the obvious choice; it is the wrong
// one here, for three reasons that all come from the same fact — IMSI
// space is ADMINISTRATIVELY ALLOCATED, not random:
//
//  1. A region's subscribers are contiguous, because operators allocate
//     IMSI blocks per region. Range sharding therefore expresses
//     "this shard is that region's" directly. A hash cannot: it puts
//     every region's subscribers on every shard, which makes
//     region-as-failure-domain impossible to express at all.
//  2. Provisioning is bulk and ordered. A range keeps a 100k-subscriber
//     activation on one shard; a hash sprays it across all of them and
//     makes every shard's write path the critical path of every
//     campaign.
//  3. Rebalancing is a range SPLIT — carve a busy range in two and move
//     one half — rather than a reshuffle of the whole key space. This
//     is the property consistent hashing exists to recover, and range
//     assignment has it natively when the key space is assigned rather
//     than hashed.
//
// The cost is real and worth naming: ranges can hot-spot if allocation
// is uneven. That is an operator-visible, operator-fixable problem (the
// per-shard saturation sources show it, and the fix is a split),
// whereas the property hashing destroys — regional locality — cannot be
// recovered at all.
//
// # THE FAILURE DOMAIN IS THE POINT
//
// Each shard carries a Region label. It is not decoration: it is what
// turns "some subscribers are failing" into "the eu-west shard is down,
// so SUPIs 00101000…-00101099… are unreachable". Errors name it, and
// the shard's identity travels with them.
type Sharded struct {
	shards []Shard
}

// Shard is one SUPI range and the backend that owns it.
type Shard struct {
	// Lo and Hi are the INCLUSIVE bounds of the IMSI numeric range.
	Lo, Hi uint64

	// Region is the failure domain this shard belongs to. Free-form
	// operator text ("eu-west", "north"), carried into errors so an
	// incident names a domain rather than a set of subscribers.
	Region string

	// Store is the backend. An interface rather than *Postgres so a
	// test can shard over fakes.
	Store Storage
}

// ErrNoShard means the SUPI falls outside every configured range.
//
// This is deliberately an ERROR and not a fallback to shard 0. A
// default shard turns a provisioning mistake into silent divergence:
// the write lands on the default while a later read — after someone
// extends the map — goes to the real owner, and the subscriber exists
// twice with different data in each place. Refusing makes the
// misconfiguration visible at the first request instead of at the
// first inconsistency.
var ErrNoShard = errors.New("store: SUPI is outside every configured shard range")

// NewSharded validates the shard map and builds the router.
//
// Validation is not a formality here. Two shards whose ranges OVERLAP
// give one SUPI two homes — reads and writes can land on different
// backends depending on iteration order — so overlap is refused at
// construction, where it costs a failed startup, rather than
// discovered later, where it costs a diverged subscriber.
func NewSharded(shards []Shard) (*Sharded, error) {
	if len(shards) == 0 {
		return nil, errors.New("store: sharded UDR needs at least one shard")
	}
	out := make([]Shard, len(shards))
	copy(out, shards)
	for i, s := range out {
		if s.Store == nil {
			return nil, fmt.Errorf("store: shard %d (%s) has no backend", i, s.Region)
		}
		if s.Lo > s.Hi {
			return nil, fmt.Errorf("store: shard %d (%s) range %d-%d is inverted",
				i, s.Region, s.Lo, s.Hi)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Lo < out[j].Lo })
	for i := 1; i < len(out); i++ {
		if out[i].Lo <= out[i-1].Hi {
			return nil, fmt.Errorf(
				"store: shard ranges overlap: %s ends at %d, %s starts at %d",
				out[i-1].Region, out[i-1].Hi, out[i].Region, out[i].Lo)
		}
	}
	return &Sharded{shards: out}, nil
}

// Shards returns the map, sorted by range. For the app's saturation
// wiring and for tests.
func (s *Sharded) Shards() []Shard { return s.shards }

// shardFor resolves a SUPI to its owning shard by binary search.
func (s *Sharded) shardFor(supi string) (*Shard, error) {
	n, err := imsiValue(supi)
	if err != nil {
		return nil, err
	}
	// First shard whose Hi is >= n; then check it actually contains n,
	// because the map is allowed to have GAPS (an operator need not
	// have allocated the whole space) and a gap must land in ErrNoShard
	// rather than in the next shard along.
	i := sort.Search(len(s.shards), func(i int) bool { return s.shards[i].Hi >= n })
	if i == len(s.shards) || n < s.shards[i].Lo {
		return nil, fmt.Errorf("%w: %s", ErrNoShard, supi)
	}
	return &s.shards[i], nil
}

// imsiValue extracts the numeric IMSI from a SUPI.
//
// SUPI is "imsi-<digits>" (TS 23.003 §2.2A). A 15-digit IMSI is below
// 2^50, so uint64 is exact — no float, no truncation, and comparisons
// are the arithmetic ones rather than lexicographic, which would put
// a 14-digit IMSI in the wrong range next to a 15-digit one.
func imsiValue(supi string) (uint64, error) {
	digits := strings.TrimPrefix(supi, "imsi-")
	if digits == supi {
		// No prefix: accept bare digits so the range map can be
		// exercised with either form, but reject anything else rather
		// than guessing.
		digits = supi
	}
	if digits == "" {
		return 0, fmt.Errorf("store: empty SUPI")
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("store: SUPI %q is not an IMSI this shard map can route: %w", supi, err)
	}
	return n, nil
}

// route is the common prologue: resolve, or fail naming the SUPI.
func (s *Sharded) route(supi string) (Storage, error) {
	sh, err := s.shardFor(supi)
	if err != nil {
		return nil, err
	}
	return sh.Store, nil
}

// --- Storage: every per-SUPI operation is a single-shard operation ---

func (s *Sharded) Get(ctx context.Context, supi string) (AuthSubscription, error) {
	st, err := s.route(supi)
	if err != nil {
		return AuthSubscription{}, err
	}
	return st.Get(ctx, supi)
}

func (s *Sharded) Put(ctx context.Context, sub AuthSubscription) error {
	st, err := s.route(sub.Supi)
	if err != nil {
		return err
	}
	return st.Put(ctx, sub)
}

func (s *Sharded) GetAmData(ctx context.Context, supi string) (AmData, error) {
	st, err := s.route(supi)
	if err != nil {
		return AmData{}, err
	}
	return st.GetAmData(ctx, supi)
}

func (s *Sharded) PutAmData(ctx context.Context, supi string, d AmData) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	return st.PutAmData(ctx, supi, d)
}

func (s *Sharded) GetSmfSelData(ctx context.Context, supi string) (SmfSelData, error) {
	st, err := s.route(supi)
	if err != nil {
		return SmfSelData{}, err
	}
	return st.GetSmfSelData(ctx, supi)
}

func (s *Sharded) PutSmfSelData(ctx context.Context, supi string, d SmfSelData) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	return st.PutSmfSelData(ctx, supi, d)
}

func (s *Sharded) GetSmData(ctx context.Context, supi string) ([]byte, error) {
	st, err := s.route(supi)
	if err != nil {
		return nil, err
	}
	return st.GetSmData(ctx, supi)
}

func (s *Sharded) PutSmData(ctx context.Context, supi string, raw []byte) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	return st.PutSmData(ctx, supi, raw)
}

func (s *Sharded) GetSmPolicyData(ctx context.Context, supi string) ([]byte, error) {
	st, err := s.route(supi)
	if err != nil {
		return nil, err
	}
	return st.GetSmPolicyData(ctx, supi)
}

func (s *Sharded) PutSmPolicyData(ctx context.Context, supi string, raw []byte) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	return st.PutSmPolicyData(ctx, supi, raw)
}

func (s *Sharded) GetUePolicySet(ctx context.Context, supi string) ([]byte, error) {
	st, err := s.route(supi)
	if err != nil {
		return nil, err
	}
	policyStore, ok := st.(UEPolicyStorage)
	if !ok {
		return nil, errors.New("UDR shard does not support UE policy sets")
	}
	return policyStore.GetUePolicySet(ctx, supi)
}

func (s *Sharded) PutUePolicySet(ctx context.Context, supi string, raw []byte) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	policyStore, ok := st.(UEPolicyStorage)
	if !ok {
		return errors.New("UDR shard does not support UE policy sets")
	}
	return policyStore.PutUePolicySet(ctx, supi, raw)
}

func (s *Sharded) GetAmfContext(ctx context.Context, supi string) ([]byte, error) {
	st, err := s.route(supi)
	if err != nil {
		return nil, err
	}
	return st.GetAmfContext(ctx, supi)
}

func (s *Sharded) PutAmfContext(ctx context.Context, supi string, raw []byte) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	return st.PutAmfContext(ctx, supi, raw)
}

func (s *Sharded) DeleteAmfContext(ctx context.Context, supi string) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	return st.DeleteAmfContext(ctx, supi)
}

func (s *Sharded) UpdateSequenceNumber(ctx context.Context, supi string, sn SequenceNumber) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	return st.UpdateSequenceNumber(ctx, supi, sn)
}

func (s *Sharded) Delete(ctx context.Context, supi string) error {
	st, err := s.route(supi)
	if err != nil {
		return err
	}
	return st.Delete(ctx, supi)
}

// --- OAM fan-outs ---

// ListSubscribers merges every shard's summary.
//
// A shard error FAILS THE WHOLE CALL rather than returning what the
// reachable shards had. That is the deliberate choice: this list backs
// the operator console, and a silently short list reads as "those
// subscribers do not exist" — which is how a down shard becomes a
// re-provisioning incident that puts the same subscriber in two places
// with different data. An error is recoverable; a plausible wrong
// answer is not.
func (s *Sharded) ListSubscribers(ctx context.Context) ([]SubscriberSummary, error) {
	out, err := fanOut(ctx, s.shards, func(ctx context.Context, st Storage) ([]SubscriberSummary, error) {
		return st.ListSubscribers(ctx)
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Supi < out[j].Supi })
	return out, nil
}

// ListPolicies merges every shard's policy summary. Same failure
// semantics as ListSubscribers, for the same reason.
func (s *Sharded) ListPolicies(ctx context.Context) ([]PolicySummary, error) {
	out, err := fanOut(ctx, s.shards, func(ctx context.Context, st Storage) ([]PolicySummary, error) {
		return st.ListPolicies(ctx)
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Supi < out[j].Supi })
	return out, nil
}

// fanOut runs fn against every shard concurrently and concatenates the
// results. The first error wins and names its shard's region, because
// "the UDR list failed" is not an actionable message and "the eu-west
// shard is unreachable" is.
func fanOut[T any](ctx context.Context, shards []Shard,
	fn func(context.Context, Storage) ([]T, error)) ([]T, error) {

	type result struct {
		items []T
		err   error
	}
	results := make([]result, len(shards))
	var wg sync.WaitGroup
	for i := range shards {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			items, err := fn(ctx, shards[i].Store)
			if err != nil {
				err = fmt.Errorf("store: shard %d (region %s, %d-%d): %w",
					i, shards[i].Region, shards[i].Lo, shards[i].Hi, err)
			}
			results[i] = result{items: items, err: err}
		}(i)
	}
	wg.Wait()

	var out []T
	for _, r := range results {
		if r.err != nil {
			return nil, r.err
		}
		out = append(out, r.items...)
	}
	return out, nil
}
