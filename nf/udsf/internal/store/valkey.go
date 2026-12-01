// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Valkey is a Storage backed by Valkey via the redis-protocol client.
// It is the only production Storage implementation; tests provide
// their own mocks of the Storage interface.
type Valkey struct {
	cfg Config

	mu sync.RWMutex
	// UniversalClient, not *redis.Client: go-redis returns a
	// ClusterClient when it is given more than one address, so single
	// -node, Sentinel and Cluster all reach the store through ONE code
	// path. Every command below is single-key or explicitly
	// shard-aware, so nothing here needs to know which it got.
	cli redis.UniversalClient
	// clustered records what we actually built, so ListRecords can pick
	// the right SCAN strategy without type-asserting on every call.
	clustered bool
	// poolSize is the PER-NODE connection ceiling go-redis resolved.
	poolSize int
}

// resolvedPoolSize reports the per-node pool ceiling actually in force.
func resolvedPoolSize(cli redis.UniversalClient, configured int) int {
	if configured > 0 {
		return configured
	}
	if c, ok := cli.(*redis.Client); ok {
		return c.Options().PoolSize
	}
	// ClusterClient: every node is built from the same options, so ask
	// the cluster's own resolved per-node PoolSize.
	if cc, ok := cli.(*redis.ClusterClient); ok {
		if o := cc.Options(); o != nil && o.PoolSize > 0 {
			return o.PoolSize
		}
	}
	return 0
}

// NewValkey constructs a Valkey-backed Storage. The connection is
// established by Start.
func NewValkey(cfg Config) (*Valkey, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Valkey{cfg: cfg}, nil
}

// Name implements lifecycle.Component.
func (v *Valkey) Name() string { return "valkey" }

// Start opens the redis-protocol connection and PINGs to fail-fast on
// an unreachable backend.
func (v *Valkey) Start(ctx context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cli != nil {
		return errors.New("store: Start called twice")
	}
	addrs := v.cfg.Endpoints
	clustered := len(addrs) > 1
	if len(addrs) == 0 {
		addrs = []string{v.cfg.Endpoint}
	}
	// NewUniversalClient returns a ClusterClient for >1 address and a
	// plain Client for one. DB is meaningless in cluster mode (there is
	// only db 0) and go-redis rejects a non-zero DB there, so it is
	// only passed in the single-node case.
	opts := &redis.UniversalOptions{
		Addrs:        addrs,
		Username:     v.cfg.Username,
		Password:     v.cfg.Password,
		DialTimeout:  v.cfg.DialTimeout,
		ReadTimeout:  v.cfg.ReadTimeout,
		WriteTimeout: v.cfg.WriteTimeout,
	}
	if !clustered {
		opts.DB = v.cfg.DB
	}
	cli := redis.NewUniversalClient(opts)
	if err := cli.Ping(ctx).Err(); err != nil {
		_ = cli.Close()
		return fmt.Errorf("store: ping valkey: %w", err)
	}
	v.cli, v.clustered = cli, clustered
	// go-redis resolves an unset PoolSize to 10*GOMAXPROCS per node.
	// Record what it actually chose, so the saturation denominator is
	// the real pool and not a zero that would render every reading 0%.
	v.poolSize = resolvedPoolSize(cli, opts.PoolSize)
	return nil
}

// Stop closes the redis client. Idempotent.
func (v *Valkey) Stop(_ context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cli == nil {
		return nil
	}
	err := v.cli.Close()
	v.cli = nil
	if err != nil {
		return fmt.Errorf("store: close valkey: %w", err)
	}
	return nil
}

// Check PINGs Valkey. Suitable for health.Registry.Register("valkey", v.Check).
func (v *Valkey) Check(ctx context.Context) error {
	cli, err := v.getClient()
	if err != nil {
		return err
	}
	return cli.Ping(ctx).Err()
}

// envelope is the JSON wire format stored at the Valkey key — body
// plus the spec-defined RecordMeta fields. JSON is chosen over a
// custom binary because the per-record payloads are kilobytes at most
// and ops-debuggability of values via `valkey-cli GET <key>` is high.
type envelope struct {
	Body        []byte              `json:"body"`
	Tags        map[string][]string `json:"tags,omitempty"`
	TTL         *time.Time          `json:"ttl,omitempty"`
	SchemaID    string              `json:"schema_id,omitempty"`
	ContentType string              `json:"content_type,omitempty"`
}

// PutRecord writes (body, meta) under the record key. If meta.TTL is
// non-zero, sets a Valkey SETEX duration matching meta.TTL. If
// cfg.MinReplicas > 0, issues a WAIT N TIMEOUT after the SET so the
// call doesn't return until N replicas have ACK'd.
func (v *Valkey) PutRecord(ctx context.Context, realm, storage, recordID string, body []byte, meta Meta) error {
	defer observe()() // saturation bracket (see observe.go)
	cli, err := v.getClient()
	if err != nil {
		return err
	}
	if err := validateIDs(realm, storage, recordID); err != nil {
		return err
	}
	env := envelope{Body: body, Tags: meta.Tags, SchemaID: meta.SchemaID, ContentType: meta.ContentType}
	var expiry time.Duration
	if !meta.TTL.IsZero() {
		expiry = time.Until(meta.TTL)
		if expiry <= 0 {
			return fmt.Errorf("store: TTL %v is in the past", meta.TTL)
		}
		env.TTL = &meta.TTL
	}
	blob, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("store: encode envelope: %w", err)
	}
	if err := cli.Set(ctx, v.recordKey(realm, storage, recordID), blob, expiry).Err(); err != nil {
		return fmt.Errorf("store: SET: %w", err)
	}
	if v.cfg.MinReplicas > 0 {
		// WAIT blocks until N replicas have replicated the prior write
		// or the timeout fires. We do NOT treat a partial ACK count as
		// an error — the call returns success once SET landed locally.
		// Operators set MinReplicas only for security-context writes
		// per the implementation plan.
		v.waitForReplicas(ctx, v.recordKey(realm, storage, recordID))
	}
	return nil
}

// GetRecord returns (body, meta, nil) on success or
// (nil, Meta{}, ErrNotFound) when the key is absent.
func (v *Valkey) GetRecord(ctx context.Context, realm, storage, recordID string) ([]byte, Meta, error) {
	defer observe()() // saturation bracket (see observe.go)
	cli, err := v.getClient()
	if err != nil {
		return nil, Meta{}, err
	}
	if err := validateIDs(realm, storage, recordID); err != nil {
		return nil, Meta{}, err
	}
	raw, err := cli.Get(ctx, v.recordKey(realm, storage, recordID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, Meta{}, ErrNotFound
	}
	if err != nil {
		return nil, Meta{}, fmt.Errorf("store: GET: %w", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, Meta{}, fmt.Errorf("store: decode envelope: %w", err)
	}
	m := Meta{Tags: env.Tags, SchemaID: env.SchemaID, ContentType: env.ContentType}
	if env.TTL != nil {
		m.TTL = *env.TTL
	}
	return env.Body, m, nil
}

// DeleteRecord removes the key. Returns ErrNotFound if it was already
// absent — the HTTP layer can choose to treat that as 204 or 404 per
// the spec's wording (TS 29.598 §5.2.2.5 allows either depending on
// idempotency requirements).
func (v *Valkey) DeleteRecord(ctx context.Context, realm, storage, recordID string) error {
	defer observe()() // saturation bracket (see observe.go)
	cli, err := v.getClient()
	if err != nil {
		return err
	}
	if err := validateIDs(realm, storage, recordID); err != nil {
		return err
	}
	n, err := cli.Del(ctx, v.recordKey(realm, storage, recordID)).Result()
	if err != nil {
		return fmt.Errorf("store: DEL: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListRecords implements Storage — an OAM/observability bulk read of every
// record under (realm, storage). Nudsf-DR has no list operation, so this
// scans the Valkey keyspace by the shared key prefix and reads each value.
// Bounded to maxListRecords so a large storage can't stall the caller; a
// key that expires between SCAN and GET is silently skipped.
func (v *Valkey) ListRecords(ctx context.Context, realm, storage string) ([]ListedRecord, error) {
	defer observe()() // saturation bracket (see observe.go)
	cli, err := v.getClient()
	if err != nil {
		return nil, err
	}
	if realm == "" || storage == "" {
		return nil, errors.New("store: realm and storage are required")
	}
	const maxListRecords = 1000
	prefix := "nudsf:dr:" + url.PathEscape(realm) + "/" + url.PathEscape(storage) + "/"

	// SCAN IS PER-NODE. On a single node one cursor walks the whole
	// keyspace. In CLUSTER mode a cursor walks the keyspace of ONE
	// node, so a bare SCAN returns only the records that happen to live
	// on whichever shard the command was routed to — a SHORT list, with
	// no error and no way for the caller to tell. That silent
	// under-reporting is the specific hazard of sharding a store whose
	// only enumeration primitive is a keyspace walk.
	//
	// ForEachMaster fans the walk across every shard. Records are
	// unordered either way (SCAN guarantees no order), so the merged
	// result is exactly as ordered as it was before: not at all.
	out := make([]ListedRecord, 0, 64)
	collect := func(ctx context.Context, node redis.UniversalClient) error {
		var cursor uint64
		for {
			keys, cur, err := node.Scan(ctx, cursor, prefix+"*", 200).Result()
			if err != nil {
				return fmt.Errorf("store: SCAN: %w", err)
			}
			for _, k := range keys {
				raw, err := node.Get(ctx, k).Bytes()
				if errors.Is(err, redis.Nil) {
					continue
				}
				if err != nil {
					return fmt.Errorf("store: GET: %w", err)
				}
				var env envelope
				if json.Unmarshal(raw, &env) != nil {
					continue
				}
				id := strings.TrimSuffix(strings.TrimPrefix(k[len(prefix):], "{"), "}")
				if dec, derr := url.PathUnescape(id); derr == nil {
					id = dec
				}
				out = append(out, ListedRecord{RecordID: id, Body: env.Body})
				if len(out) >= maxListRecords {
					return errListFull
				}
			}
			cursor = cur
			if cursor == 0 {
				return nil
			}
		}
	}

	if cc, ok := cli.(*redis.ClusterClient); ok {
		// ForEachMaster runs the callback CONCURRENTLY per shard, so the
		// shared `out` slice needs a lock. The bound is checked under the
		// same lock or two shards could both append past maxListRecords.
		var mu sync.Mutex
		err := cc.ForEachMaster(ctx, func(ctx context.Context, node *redis.Client) error {
			return collectLocked(ctx, node, prefix, &mu, &out, maxListRecords)
		})
		if err != nil && !errors.Is(err, errListFull) {
			return nil, err
		}
		return out, nil
	}
	if err := collect(ctx, cli); err != nil && !errors.Is(err, errListFull) {
		return nil, err
	}
	return out, nil
}

// errListFull unwinds the per-shard walk once the cap is reached. It is
// a control signal, not a failure — ForEachMaster stops on the first
// error, which is precisely the behaviour wanted here.
var errListFull = errors.New("store: list bound reached")

// collectLocked is the cluster arm of ListRecords' walk: same logic,
// but appending under a mutex because ForEachMaster runs shards
// concurrently.
func collectLocked(ctx context.Context, node *redis.Client, prefix string,
	mu *sync.Mutex, out *[]ListedRecord, max int) error {
	var cursor uint64
	for {
		keys, cur, err := node.Scan(ctx, cursor, prefix+"*", 200).Result()
		if err != nil {
			return fmt.Errorf("store: SCAN: %w", err)
		}
		for _, k := range keys {
			blob, err := node.Get(ctx, k).Bytes()
			if errors.Is(err, redis.Nil) {
				continue
			}
			if err != nil {
				return fmt.Errorf("store: GET: %w", err)
			}
			var env envelope
			if json.Unmarshal(blob, &env) != nil {
				continue
			}
			id := strings.TrimSuffix(strings.TrimPrefix(k[len(prefix):], "{"), "}")
			if dec, derr := url.PathUnescape(id); derr == nil {
				id = dec
			}
			mu.Lock()
			if len(*out) >= max {
				mu.Unlock()
				return errListFull
			}
			*out = append(*out, ListedRecord{RecordID: id, Body: env.Body})
			mu.Unlock()
		}
		cursor = cur
		if cursor == 0 {
			return nil
		}
	}
}

// waitForReplicas issues WAIT for the write just performed on `key`.
//
// WAIT is inherently NODE-SCOPED: it asks the node that served the
// preceding write on this connection how many of ITS replicas have
// caught up. On a single node that is unambiguous. In CLUSTER mode it
// is not — a ClusterClient routes each command to the node owning that
// command's key, and WAIT carries no key, so a bare Wait() would land
// on an arbitrary shard and cheerfully report the replication state of
// a node that never saw the write. That is worse than not waiting: it
// returns a confident answer about the wrong thing.
//
// MasterForKey resolves the shard that owns this record, so the WAIT
// goes to the node that actually took the SET.
func (v *Valkey) waitForReplicas(ctx context.Context, key string) {
	n, timeout := v.cfg.MinReplicas, v.cfg.ReplicaWaitTimeout
	switch c := v.cli.(type) {
	case *redis.ClusterClient:
		master, err := c.MasterForKey(ctx, key)
		if err != nil {
			return // topology in flux; the SET already succeeded
		}
		_ = master.Wait(ctx, n, timeout)
	case *redis.Client:
		_ = c.Wait(ctx, n, timeout)
	}
}

// PoolStatsByShard reports connection-pool stats PER SHARD.
//
// Aggregation is the wrong shape for a saturation gauge here: summed
// across N shards, one exhausted pool hides behind N idle ones and the
// utilisation reads comfortable while callers block. The saturation
// source reports the WORST shard for exactly that reason.
//
// The map is keyed by node address; a single node reports one entry
// under its endpoint.
func (v *Valkey) PoolStatsByShard() map[string]*redis.PoolStats {
	v.mu.RLock()
	cli, clustered := v.cli, v.clustered
	v.mu.RUnlock()
	if cli == nil {
		return nil
	}
	out := map[string]*redis.PoolStats{}
	if clustered {
		cc, ok := cli.(*redis.ClusterClient)
		if !ok {
			return nil
		}
		// ForEachMaster runs concurrently, so the map needs guarding.
		var mu sync.Mutex
		_ = cc.ForEachMaster(context.Background(), func(_ context.Context, node *redis.Client) error {
			st := node.PoolStats()
			mu.Lock()
			out[node.Options().Addr] = st
			mu.Unlock()
			return nil
		})
		return out
	}
	if c, ok := cli.(*redis.Client); ok {
		out[c.Options().Addr] = c.PoolStats()
	}
	return out
}

// PoolSizePerShard is the configured per-node maximum. It is the
// denominator PoolStatsByShard's counters must be read against — a
// per-shard number against a per-shard gauge.
func (v *Valkey) PoolSizePerShard() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.poolSize
}

func (v *Valkey) getClient() (redis.UniversalClient, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.cli == nil {
		return nil, ErrNotStarted
	}
	return v.cli, nil
}

// key constructs the Valkey key. Each path segment is url.PathEscape'd
// so record IDs containing slashes or colons can't accidentally
// collide across keys.
//
// With hash tagging on, the record ID is wrapped in braces. Valkey
// hashes ONLY what is between the first '{' and the next '}', so every
// record sharing a record ID lands on one slot — for UE context, where
// the record ID is the SUPI, that puts a UE's whole state on one shard.
// The braces are inert on a single node.
func key(realm, storage, recordID string) string {
	return keyTagged(realm, storage, recordID, false)
}

func keyTagged(realm, storage, recordID string, tag bool) string {
	id := url.PathEscape(recordID)
	if tag {
		id = "{" + id + "}"
	}
	return "nudsf:dr:" +
		url.PathEscape(realm) + "/" +
		url.PathEscape(storage) + "/" +
		id
}

// recordKey is the instance-scoped form used by every operation.
func (v *Valkey) recordKey(realm, storage, recordID string) string {
	return keyTagged(realm, storage, recordID, v.cfg.HashTagRecords)
}

func validateIDs(realm, storage, recordID string) error {
	if realm == "" {
		return errors.New("store: realm is empty")
	}
	if storage == "" {
		return errors.New("store: storage is empty")
	}
	if recordID == "" {
		return errors.New("store: recordID is empty")
	}
	return nil
}
