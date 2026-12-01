// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package leader_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/makemytechnology/mmt-studio-core/platform/leader"
)

// startEtcd spins up a single-node bitnami etcd container exposing the
// client port, and returns the host:port endpoint plus a teardown.
// Skips the test if Docker is unavailable.
func startEtcd(t *testing.T, ctx context.Context) (endpoint string, teardown func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		// gcr.io/etcd-development is the upstream-published etcd dev
		// image; bitnami's tag manifest disappeared 2026-05-25.
		Image:        "gcr.io/etcd-development/etcd:v3.5.16",
		ExposedPorts: []string{"2379/tcp"},
		Cmd: []string{
			"/usr/local/bin/etcd",
			"--listen-client-urls=http://0.0.0.0:2379",
			"--advertise-client-urls=http://0.0.0.0:2379",
		},
		WaitingFor: wait.ForLog("ready to serve client requests").WithStartupTimeout(60 * time.Second),
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("skip: cannot start etcd container (Docker?): %v", err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("etcd host: %v", err)
	}
	port, err := container.MappedPort(ctx, "2379")
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("etcd port: %v", err)
	}
	endpoint = fmt.Sprintf("%s:%s", host, port.Port())
	return endpoint, func() { _ = testcontainers.TerminateContainer(container) }
}

func newClient(t *testing.T, ctx context.Context, endpoint string) *leader.Client {
	t.Helper()
	c, err := leader.New(leader.Config{
		Endpoints:        []string{endpoint},
		DialTimeout:      5 * time.Second,
		SessionTTL:       5,
		OperationTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	return c
}

func TestLock_AcquireAndRelease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	ep, down := startEtcd(t, ctx)
	defer down()

	c := newClient(t, ctx, ep)

	lk, err := c.Lock(ctx, "/mmt/test/single")
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if lk.Key() == "" {
		t.Error("Lock.Key() should be non-empty after acquire")
	}
	if err := c.Check(ctx); err != nil {
		t.Errorf("Check after Lock: %v", err)
	}
	if err := lk.Release(ctx); err != nil {
		t.Errorf("Release: %v", err)
	}
}

func TestLock_TwoClientsContend(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	ep, down := startEtcd(t, ctx)
	defer down()

	c1 := newClient(t, ctx, ep)
	c2 := newClient(t, ctx, ep)

	const key = "/mmt/test/contended"

	lk1, err := c1.Lock(ctx, key)
	if err != nil {
		t.Fatalf("c1 Lock: %v", err)
	}

	// c2.TryLock must fail immediately while c1 holds it.
	if _, err := c2.TryLock(ctx, key); !errors.Is(err, leader.ErrAlreadyHeld) {
		t.Errorf("c2 TryLock while held=%v, want ErrAlreadyHeld", err)
	}

	// A blocking Lock from c2 in the background must unblock when c1
	// releases.
	acquired := make(chan *leader.Lock, 1)
	acqErr := make(chan error, 1)
	go func() {
		lk, err := c2.Lock(ctx, key)
		if err != nil {
			acqErr <- err
			return
		}
		acquired <- lk
	}()

	// Give c2 a moment to start blocking, then release.
	time.Sleep(200 * time.Millisecond)
	if err := lk1.Release(ctx); err != nil {
		t.Fatalf("c1 Release: %v", err)
	}

	select {
	case lk2 := <-acquired:
		_ = lk2.Release(ctx)
	case err := <-acqErr:
		t.Errorf("c2 Lock errored: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("c2 Lock did not acquire after c1 released")
	}
}

func TestLock_DifferentKeysDontBlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()
	c := newClient(t, ctx, ep)

	lk1, err := c.Lock(ctx, "/mmt/test/a")
	if err != nil {
		t.Fatalf("Lock a: %v", err)
	}
	// Different key — should acquire immediately.
	tryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	lk2, err := c.Lock(tryCtx, "/mmt/test/b")
	if err != nil {
		t.Fatalf("Lock b should not block on a: %v", err)
	}
	_ = lk2.Release(ctx)
	_ = lk1.Release(ctx)
}

func TestLock_CtxCancelAborts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()
	c1 := newClient(t, ctx, ep)
	c2 := newClient(t, ctx, ep)

	const key = "/mmt/test/cancel"
	lk1, err := c1.Lock(ctx, key)
	if err != nil {
		t.Fatalf("c1 Lock: %v", err)
	}
	defer func() { _ = lk1.Release(ctx) }()

	shortCtx, shortCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer shortCancel()
	start := time.Now()
	_, err = c2.Lock(shortCtx, key)
	elapsed := time.Since(start)
	if err == nil {
		t.Error("c2 Lock should fail when ctx expires before c1 releases")
	}
	if elapsed > 2*time.Second {
		t.Errorf("ctx timeout took %v, expected ~300ms", elapsed)
	}
}

func TestLock_EmptyKeyRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()
	c := newClient(t, ctx, ep)

	if _, err := c.Lock(ctx, ""); err == nil {
		t.Error("empty key should be rejected")
	}
	if _, err := c.TryLock(ctx, ""); err == nil {
		t.Error("empty key in TryLock should be rejected")
	}
}

func TestStartTwiceErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	c, err := leader.New(leader.Config{
		Endpoints:        []string{ep},
		DialTimeout:      5 * time.Second,
		SessionTTL:       5,
		OperationTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Start(ctx); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	defer func() { _ = c.Stop(ctx) }()
	if err := c.Start(ctx); err == nil {
		t.Error("second Start should error")
	}
}

func TestStopIsIdempotent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startEtcd(t, ctx)
	defer down()

	c, _ := leader.New(leader.Config{
		Endpoints:        []string{ep},
		DialTimeout:      5 * time.Second,
		SessionTTL:       5,
		OperationTimeout: 5 * time.Second,
	})
	if err := c.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := c.Stop(ctx); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if err := c.Stop(ctx); err != nil {
		t.Errorf("second Stop: %v", err)
	}
	if _, err := c.Lock(ctx, "/x"); !errors.Is(err, leader.ErrNotStarted) {
		t.Errorf("Lock after Stop=%v, want ErrNotStarted", err)
	}
}

func TestStartFailsOnUnreachable(t *testing.T) {
	c, err := leader.New(leader.Config{
		Endpoints:        []string{"127.0.0.1:1"},
		DialTimeout:      300 * time.Millisecond,
		SessionTTL:       5,
		OperationTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Start(ctx); err == nil {
		t.Error("Start should fail on unreachable etcd")
	}
}
