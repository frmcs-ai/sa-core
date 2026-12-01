// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/store"
)

// startValkey runs a Valkey container exposing 6379 and returns the
// host:port endpoint plus a teardown. Skips on Docker absence.
func startValkey(t *testing.T, ctx context.Context) (endpoint string, teardown func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		Image:        "valkey/valkey:7-alpine",
		ExposedPorts: []string{"6379/tcp"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("skip: cannot start valkey container (Docker?): %v", err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		_ = testcontainers.TerminateContainer(c)
		t.Fatalf("valkey host: %v", err)
	}
	port, err := c.MappedPort(ctx, "6379")
	if err != nil {
		_ = testcontainers.TerminateContainer(c)
		t.Fatalf("valkey port: %v", err)
	}
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

func newValkey(t *testing.T, ctx context.Context, endpoint string) *store.Valkey {
	t.Helper()
	v, err := store.NewValkey(store.Config{
		Endpoint:     endpoint,
		DialTimeout:  3 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewValkey: %v", err)
	}
	if err := v.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = v.Stop(context.Background()) })
	return v
}

func TestPutGetDelete_RoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()
	v := newValkey(t, ctx, ep)

	body := []byte(`{"supi":"imsi-001010000000001","amf-context":"..."}`)
	meta := store.Meta{
		Tags:     map[string][]string{"nf": {"amf"}},
		SchemaID: "amf-ue-ctx-v1",
	}

	if err := v.PutRecord(ctx, "amf", "ue-ctx", "r1", body, meta); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}
	gotBody, gotMeta, err := v.GetRecord(ctx, "amf", "ue-ctx", "r1")
	if err != nil {
		t.Fatalf("GetRecord: %v", err)
	}
	if string(gotBody) != string(body) {
		t.Errorf("body=%q, want %q", string(gotBody), string(body))
	}
	if gotMeta.SchemaID != meta.SchemaID {
		t.Errorf("schema=%q, want %q", gotMeta.SchemaID, meta.SchemaID)
	}
	if got, want := gotMeta.Tags["nf"], meta.Tags["nf"]; len(got) != 1 || got[0] != want[0] {
		t.Errorf("tags[nf]=%v, want %v", got, want)
	}

	if err := v.DeleteRecord(ctx, "amf", "ue-ctx", "r1"); err != nil {
		t.Fatalf("DeleteRecord: %v", err)
	}
	if _, _, err := v.GetRecord(ctx, "amf", "ue-ctx", "r1"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetRecord after Delete=%v, want ErrNotFound", err)
	}
	if err := v.DeleteRecord(ctx, "amf", "ue-ctx", "r1"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Delete on absent record=%v, want ErrNotFound", err)
	}
}

func TestPutWithTTL_ExpiresInValkey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()
	v := newValkey(t, ctx, ep)

	// TTL = now + 1s; after the TTL passes, Valkey auto-deletes.
	ttl := time.Now().Add(1 * time.Second)
	if err := v.PutRecord(ctx, "r", "s", "expiring", []byte("x"), store.Meta{TTL: ttl}); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}
	if _, _, err := v.GetRecord(ctx, "r", "s", "expiring"); err != nil {
		t.Fatalf("immediate Get: %v", err)
	}
	// Wait past the TTL.
	time.Sleep(1500 * time.Millisecond)
	if _, _, err := v.GetRecord(ctx, "r", "s", "expiring"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("after TTL expiry Get=%v, want ErrNotFound", err)
	}
}

func TestPutWithPastTTL_Rejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()
	v := newValkey(t, ctx, ep)

	pastTTL := time.Now().Add(-1 * time.Hour)
	err := v.PutRecord(ctx, "r", "s", "rid", []byte("x"), store.Meta{TTL: pastTTL})
	if err == nil {
		t.Error("Put with past TTL should be rejected")
	}
}

func TestKeysDoNotCollideAcrossSegments(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()
	v := newValkey(t, ctx, ep)

	// (realm="a/b", storage="c", recordID="d") and
	// (realm="a", storage="b/c", recordID="d") must NOT collide even
	// though a naive "a/b/c/d" join would make them identical.
	if err := v.PutRecord(ctx, "a/b", "c", "d", []byte("first"), store.Meta{}); err != nil {
		t.Fatalf("Put 1: %v", err)
	}
	if err := v.PutRecord(ctx, "a", "b/c", "d", []byte("second"), store.Meta{}); err != nil {
		t.Fatalf("Put 2: %v", err)
	}
	got1, _, _ := v.GetRecord(ctx, "a/b", "c", "d")
	got2, _, _ := v.GetRecord(ctx, "a", "b/c", "d")
	if string(got1) != "first" || string(got2) != "second" {
		t.Errorf("keys collided: got1=%q got2=%q", got1, got2)
	}
}

func TestEmptyIDsRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()
	v := newValkey(t, ctx, ep)

	cases := [][3]string{
		{"", "s", "r"},
		{"r", "", "r"},
		{"r", "s", ""},
	}
	for _, c := range cases {
		if err := v.PutRecord(ctx, c[0], c[1], c[2], nil, store.Meta{}); err == nil {
			t.Errorf("Put(%q,%q,%q) should reject empty id", c[0], c[1], c[2])
		}
	}
}

func TestCheckLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()

	v, _ := store.NewValkey(store.Config{
		Endpoint:    ep,
		DialTimeout: 3 * time.Second,
	})
	if err := v.Check(ctx); !errors.Is(err, store.ErrNotStarted) {
		t.Errorf("Check before Start=%v, want ErrNotStarted", err)
	}
	if err := v.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := v.Check(ctx); err != nil {
		t.Errorf("Check after Start: %v", err)
	}
	if err := v.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := v.Check(ctx); !errors.Is(err, store.ErrNotStarted) {
		t.Errorf("Check after Stop=%v, want ErrNotStarted", err)
	}
}

func TestStartFailsOnUnreachable(t *testing.T) {
	v, err := store.NewValkey(store.Config{
		Endpoint:    "127.0.0.1:1",
		DialTimeout: 300 * time.Millisecond,
		ReadTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewValkey: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := v.Start(ctx); err == nil {
		t.Error("Start should fail on unreachable Valkey")
	}
}

func TestStartTwiceErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()

	v, _ := store.NewValkey(store.Config{Endpoint: ep, DialTimeout: 3 * time.Second})
	if err := v.Start(ctx); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	defer func() { _ = v.Stop(ctx) }()
	if err := v.Start(ctx); err == nil {
		t.Error("second Start should error")
	}
}

func TestStopIsIdempotent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ep, down := startValkey(t, ctx)
	defer down()

	v, _ := store.NewValkey(store.Config{Endpoint: ep, DialTimeout: 3 * time.Second})
	if err := v.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := v.Stop(ctx); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if err := v.Stop(ctx); err != nil {
		t.Errorf("second Stop should be no-op, got %v", err)
	}
}
