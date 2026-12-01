// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// NOTE: no `var _ server.UECMStore = ...` assertion here — the server
// package imports this one, so referencing it back would be an import
// cycle. The binding is already checked at compile time in
// nf/udm/app.go, where the result of NewUDSFContext is assigned to a
// server.UECMStore.

// udsfStub is a minimal Nudsf-DR record surface — enough to exercise
// the paths without a Valkey behind a real UDSF.
func udsfStub(t *testing.T) (*state.Client, *recStore) {
	t.Helper()
	store := &recStore{m: map[string][]byte{}}
	srv := httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			raw, _ := io.ReadAll(r.Body)
			store.put(key, raw)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			v, ok := store.get(key)
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(v)
		case http.MethodDelete:
			if !store.del(key) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})))
	t.Cleanup(srv.Close)

	cli, err := state.New(state.Config{
		Endpoint:        srv.URL,
		APIVersion:      "v1",
		RequestTimeout:  5 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := cli.Start(context.Background()); err != nil {
		t.Fatalf("state start: %v", err)
	}
	t.Cleanup(func() { _ = cli.Stop(context.Background()) })
	return cli, store
}

// recStore is guarded because httptest serves each request on its own
// goroutine.
type recStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *recStore) put(k string, v []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
}

func (s *recStore) get(k string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	return v, ok
}

func (s *recStore) del(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[k]; !ok {
		return false
	}
	delete(s.m, k)
	return true
}

func (s *recStore) keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	return out
}

// UECMStore uses ErrNotFound for an absent registration. Registration
// treats that sentinel as the first-ever-registration case, while GET
// and PATCH map it to their codec-aligned 404 response. Returning nil,
// nil here would make GET emit an empty 200.
func TestGetAmfContext_AbsentMapsToClientErrNotFound(t *testing.T) {
	cli, _ := udsfStub(t)
	u := NewUDSFContext(cli)

	raw, err := u.GetAmfContext(context.Background(), "imsi-001010000000001")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent context error = %v, want client.ErrNotFound", err)
	}
	if raw != nil {
		t.Fatalf("absent context returned %q, want nil", raw)
	}
}

// Deregistration is idempotent and gets retried. Deleting a context
// that is already gone must succeed.
func TestDeleteAmfContext_AbsentIsIdempotent(t *testing.T) {
	cli, _ := udsfStub(t)
	u := NewUDSFContext(cli)

	if err := u.DeleteAmfContext(context.Background(), "imsi-001010000000002"); err != nil {
		t.Fatalf("deleting an absent context failed: %v", err)
	}
}

// AMF and SMSF contexts are different records for the same UE. If they
// collided, registering an SMSF would silently overwrite the serving
// AMF and the UE would become unreachable for paging.
func TestAmfAndSmsfContexts_DoNotCollide(t *testing.T) {
	cli, store := udsfStub(t)
	u := NewUDSFContext(cli)
	ctx := context.Background()
	const supi = "imsi-001010000000003"

	if err := u.PutAmfContext(ctx, supi, []byte(`{"amfInstanceId":"A"}`)); err != nil {
		t.Fatalf("put amf: %v", err)
	}
	if err := u.PutSmsfContext(ctx, supi, []byte(`{"smsfInstanceId":"S"}`)); err != nil {
		t.Fatalf("put smsf: %v", err)
	}
	if n := len(store.keys()); n != 2 {
		t.Fatalf("stored %d records for one UE, want 2 distinct ones", n)
	}
	var amfSeen, smsfSeen bool
	for _, k := range store.keys() {
		if strings.Contains(k, storageAMFCtx) {
			amfSeen = true
		}
		if strings.Contains(k, storageSMSFCtx) {
			smsfSeen = true
		}
	}
	if !amfSeen || !smsfSeen {
		t.Fatalf("expected both storages to be used, got keys %v", store.keys())
	}
}

// The record ID must be the SUPI verbatim. That is what makes the
// UDSF's SUPI hash tag co-locate a UE's whole state on one shard — if
// this were a derived or prefixed id, the UE's UECM context would land
// on a different shard from the rest of its context.
func TestRecordIDIsTheSUPI(t *testing.T) {
	cli, store := udsfStub(t)
	u := NewUDSFContext(cli)
	const supi = "imsi-001010000000004"

	if err := u.PutAmfContext(context.Background(), supi, []byte(`{}`)); err != nil {
		t.Fatalf("put: %v", err)
	}
	for _, k := range store.keys() {
		if !strings.Contains(k, supi) {
			t.Fatalf("record path %q does not carry the SUPI verbatim", k)
		}
	}
}

// A nil store must fail loudly rather than silently dropping UE
// context — a UDM built without its UDSF should not look healthy.
func TestNilStore_FailsRatherThanDropping(t *testing.T) {
	u := NewUDSFContext(nil)
	if err := u.PutAmfContext(context.Background(), "imsi-1", []byte(`{}`)); err == nil {
		t.Fatal("writing to an unconfigured store must fail")
	}
}
