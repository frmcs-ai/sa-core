// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package leader

import (
	"context"
	"errors"
	"fmt"
	"sync"

	clientv3 "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/concurrency"
)

// ErrNotStarted is returned by Lock / Check / Status when the Client
// has not been Started or has been Stopped.
var ErrNotStarted = errors.New("leader: client not started")

// Client owns an etcd connection plus a session bound to a TTL'd
// lease. Acquired locks are anchored to this session — if the
// process dies, the lease expires and peers can take over.
type Client struct {
	cfg Config

	mu      sync.RWMutex
	cli     *clientv3.Client
	session *concurrency.Session
}

// New constructs a Client. Connection is established by Start.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Client{cfg: cfg}, nil
}

// Name implements lifecycle.Component.
func (c *Client) Name() string { return "etcd" }

// Start dials the etcd cluster and opens a session bound to a TTL'd
// lease. Failure here means the cluster is unreachable and the NF
// should refuse readiness.
func (c *Client) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cli != nil {
		return errors.New("leader: Start called twice")
	}
	cli, err := clientv3.New(clientv3.Config{
		Endpoints:   c.cfg.Endpoints,
		DialTimeout: c.cfg.DialTimeout,
		Context:     ctx,
	})
	if err != nil {
		return fmt.Errorf("leader: dial etcd: %w", err)
	}
	// Verify the cluster is actually answering before declaring success.
	statusCtx, cancel := context.WithTimeout(ctx, c.cfg.OperationTimeout)
	defer cancel()
	if _, err := cli.Status(statusCtx, c.cfg.Endpoints[0]); err != nil {
		_ = cli.Close()
		return fmt.Errorf("leader: status probe: %w", err)
	}
	sess, err := concurrency.NewSession(cli, concurrency.WithTTL(c.cfg.SessionTTL))
	if err != nil {
		_ = cli.Close()
		return fmt.Errorf("leader: open session: %w", err)
	}
	c.cli = cli
	c.session = sess
	return nil
}

// Stop closes the session (releasing all held locks via lease
// revocation) and disconnects. Idempotent.
func (c *Client) Stop(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var firstErr error
	if c.session != nil {
		if err := c.session.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("leader: close session: %w", err)
		}
		c.session = nil
	}
	if c.cli != nil {
		if err := c.cli.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("leader: close client: %w", err)
		}
		c.cli = nil
	}
	return firstErr
}

// Check pings etcd via a Status request to the first endpoint.
// Suitable for health.Registry.Register("etcd", c.Check).
func (c *Client) Check(ctx context.Context) error {
	c.mu.RLock()
	cli := c.cli
	c.mu.RUnlock()
	if cli == nil {
		return ErrNotStarted
	}
	probeCtx, cancel := context.WithTimeout(ctx, c.cfg.OperationTimeout)
	defer cancel()
	_, err := cli.Status(probeCtx, c.cfg.Endpoints[0])
	return err
}

// Lock acquires a distributed mutex on key. Blocks until the lock
// is held or ctx is canceled. The returned Lock survives until
// Release is called or the session lease expires (e.g. on process
// death).
func (c *Client) Lock(ctx context.Context, key string) (*Lock, error) {
	if key == "" {
		return nil, errors.New("leader: key is empty")
	}
	c.mu.RLock()
	sess := c.session
	c.mu.RUnlock()
	if sess == nil {
		return nil, ErrNotStarted
	}
	mu := concurrency.NewMutex(sess, key)
	if err := mu.Lock(ctx); err != nil {
		return nil, fmt.Errorf("leader: acquire %q: %w", key, err)
	}
	return &Lock{mu: mu}, nil
}

// TryLock attempts to acquire the lock without blocking. Returns
// (lock, nil) on success, (nil, ErrAlreadyHeld) if another holder
// has it, or (nil, other error) on RPC failure.
func (c *Client) TryLock(ctx context.Context, key string) (*Lock, error) {
	if key == "" {
		return nil, errors.New("leader: key is empty")
	}
	c.mu.RLock()
	sess := c.session
	c.mu.RUnlock()
	if sess == nil {
		return nil, ErrNotStarted
	}
	mu := concurrency.NewMutex(sess, key)
	if err := mu.TryLock(ctx); err != nil {
		if errors.Is(err, concurrency.ErrLocked) {
			return nil, ErrAlreadyHeld
		}
		return nil, fmt.Errorf("leader: try-acquire %q: %w", key, err)
	}
	return &Lock{mu: mu}, nil
}

// ErrAlreadyHeld is returned by TryLock when another caller holds the
// key.
var ErrAlreadyHeld = errors.New("leader: already held by another holder")

// Lock is a held distributed mutex. Call Release exactly once.
type Lock struct {
	mu *concurrency.Mutex
}

// Release relinquishes the lock. After Release returns, peers
// blocked in Lock for the same key can proceed. Idempotent in the
// sense that Release on an already-released Lock returns the etcd
// "lease not found" error rather than panicking — callers may
// safely defer Release(ctx).
func (l *Lock) Release(ctx context.Context) error {
	return l.mu.Unlock(ctx)
}

// Key returns the actual etcd key path acquired (includes a unique
// suffix appended by the concurrency package). Useful in logs and
// in tests that need to inspect lease state.
func (l *Lock) Key() string { return l.mu.Key() }

// Etcd returns the underlying etcd v3 client, or nil if the Client
// has not been Started (or has been Stopped). Exposed so adjacent
// substrate packages (notably platform/scheduler) can reuse the same
// connection + session rather than dialling etcd a second time per
// pod. Callers MUST NOT close the returned client.
func (c *Client) Etcd() *clientv3.Client {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cli
}

// Session returns the underlying concurrency session, or nil before
// Start / after Stop. Same caveats as Etcd(). Use Session.Done() to
// observe lease expiry (a leader-elected loop should treat it as
// stepdown).
func (c *Client) Session() *concurrency.Session {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.session
}
