// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudsf_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/store"
)

// memStore is an in-memory Storage used only by these tests — it
// satisfies the same contract as *store.Valkey without needing a
// real Valkey container. Lives in _test.go so it can't be misused
// as a production fallback.
type memStore struct {
	mu      sync.Mutex
	bodies  map[string][]byte
	metas   map[string]store.Meta
	putErr  error
	getErr  error
	delErr  error
}

func newMemStore() *memStore {
	return &memStore{bodies: map[string][]byte{}, metas: map[string]store.Meta{}}
}

func (m *memStore) key(realm, storage, recordID string) string {
	return realm + "/" + storage + "/" + recordID
}

func (m *memStore) PutRecord(_ context.Context, realm, storage, recordID string, body []byte, meta store.Meta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.putErr != nil {
		return m.putErr
	}
	cp := make([]byte, len(body))
	copy(cp, body)
	m.bodies[m.key(realm, storage, recordID)] = cp
	m.metas[m.key(realm, storage, recordID)] = meta
	return nil
}

func (m *memStore) GetRecord(_ context.Context, realm, storage, recordID string) ([]byte, store.Meta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.getErr != nil {
		return nil, store.Meta{}, m.getErr
	}
	b, ok := m.bodies[m.key(realm, storage, recordID)]
	if !ok {
		return nil, store.Meta{}, store.ErrNotFound
	}
	return b, m.metas[m.key(realm, storage, recordID)], nil
}

func (m *memStore) DeleteRecord(_ context.Context, realm, storage, recordID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.delErr != nil {
		return m.delErr
	}
	if _, ok := m.bodies[m.key(realm, storage, recordID)]; !ok {
		return store.ErrNotFound
	}
	delete(m.bodies, m.key(realm, storage, recordID))
	delete(m.metas, m.key(realm, storage, recordID))
	return nil
}

func (m *memStore) ListRecords(_ context.Context, realm, storage string) ([]store.ListedRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := realm + "/" + storage + "/"
	var out []store.ListedRecord
	for k, b := range m.bodies {
		if strings.HasPrefix(k, prefix) {
			out = append(out, store.ListedRecord{RecordID: k[len(prefix):], Body: b})
		}
	}
	return out, nil
}

func newTestServer(t *testing.T, mem *memStore) (*httptest.Server, func()) {
	t.Helper()
	h := server.New(mem, nil)
	srv := httptest.NewServer(server.Router(h))
	t.Cleanup(srv.Close)
	return srv, srv.Close
}

func recordBodyJSON(t *testing.T, body []byte, tags map[string][]string, schemaID string) []byte {
	t.Helper()
	// oapi-codegen's []byte field marshals to a base64 string in JSON
	// automatically — no manual encoding needed here.
	rec := gen.Record{
		Meta:   gen.RecordMeta{},
		Blocks: &[]gen.Block{{Value: append([]byte(nil), body...)}},
	}
	if tags != nil {
		tt := tags
		rec.Meta.Tags = &tt
	}
	if schemaID != "" {
		s := schemaID
		rec.Meta.SchemaId = &s
	}
	rb := gen.RecordBody{Record: rec}
	b, err := json.Marshal(rb)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestCreateOrUpdate_CreateReturns201(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	body := recordBodyJSON(t, []byte("hello"), nil, "")
	url := srv.URL + "/r/s/records/rid"
	req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("status=%d, want 201", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); !strings.HasSuffix(loc, "/r/s/records/rid") {
		t.Errorf("Location=%q, want suffix /r/s/records/rid", loc)
	}
	if stored := mem.bodies[mem.key("r", "s", "rid")]; string(stored) != "hello" {
		t.Errorf("stored=%q, want hello", string(stored))
	}
}

func TestCreateOrUpdate_UpdateReturns204(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	// First PUT — create
	body1 := recordBodyJSON(t, []byte("v1"), nil, "")
	req1, _ := http.NewRequest(http.MethodPut, srv.URL+"/r/s/rid", bytes.NewReader(body1))
	_ = req1 // need full URL
	req1, _ = http.NewRequest(http.MethodPut, srv.URL+"/r/s/records/rid", bytes.NewReader(body1))
	req1.Header.Set("Content-Type", "application/json")
	resp1, _ := http.DefaultClient.Do(req1)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("first PUT status=%d, want 201", resp1.StatusCode)
	}

	// Second PUT — update
	body2 := recordBodyJSON(t, []byte("v2"), nil, "")
	req2, _ := http.NewRequest(http.MethodPut, srv.URL+"/r/s/records/rid", bytes.NewReader(body2))
	req2.Header.Set("Content-Type", "application/json")
	resp2, _ := http.DefaultClient.Do(req2)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent {
		t.Errorf("update PUT status=%d, want 204", resp2.StatusCode)
	}
	if stored := mem.bodies[mem.key("r", "s", "rid")]; string(stored) != "v2" {
		t.Errorf("after update, stored=%q, want v2", string(stored))
	}
}

func TestGet_OKWithFullMeta(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	// Seed.
	mem.bodies[mem.key("r", "s", "rid")] = []byte("payload-bytes")
	mem.metas[mem.key("r", "s", "rid")] = store.Meta{
		Tags:     map[string][]string{"nf": {"amf"}},
		SchemaID: "amf-ctx-v1",
	}

	resp, err := http.Get(srv.URL + "/r/s/records/rid")
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	var rb gen.RecordBody
	if err := json.NewDecoder(resp.Body).Decode(&rb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rb.Record.Blocks == nil || len(*rb.Record.Blocks) != 1 {
		t.Fatal("expected exactly one block")
	}
	got := (*rb.Record.Blocks)[0].Value
	if string(got) != "payload-bytes" {
		t.Errorf("body=%q, want payload-bytes", string(got))
	}
	if rb.Record.Meta.SchemaId == nil || *rb.Record.Meta.SchemaId != "amf-ctx-v1" {
		t.Errorf("schemaId not propagated")
	}
	if rb.Record.Meta.Tags == nil {
		t.Fatal("tags not propagated")
	}
	if got := (*rb.Record.Meta.Tags)["nf"]; len(got) != 1 || got[0] != "amf" {
		t.Errorf("tags[nf]=%v, want [amf]", got)
	}
}

func TestGet_NotFoundReturnsProblemDetails(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	resp, err := http.Get(srv.URL + "/r/s/records/missing")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/problem+json") {
		t.Errorf("Content-Type=%q, want application/problem+json", ct)
	}
	var pd struct {
		Cause  string `json:"cause"`
		Status int    `json:"status"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pd)
	if pd.Cause != "RECORD_NOT_FOUND" {
		t.Errorf("cause=%q, want RECORD_NOT_FOUND", pd.Cause)
	}
	if pd.Status != http.StatusNotFound {
		t.Errorf("status=%d, want 404", pd.Status)
	}
}

func TestDelete_RemovesAndReturns204(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	mem.bodies[mem.key("r", "s", "rid")] = []byte("x")
	mem.metas[mem.key("r", "s", "rid")] = store.Meta{}

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/r/s/records/rid", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status=%d, want 204", resp.StatusCode)
	}
	if _, ok := mem.bodies[mem.key("r", "s", "rid")]; ok {
		t.Error("record should have been removed")
	}
}

func TestDelete_AbsentRecord_Returns404(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/r/s/records/nope", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", resp.StatusCode)
	}
}

func TestCreateOrUpdate_RejectsZeroBlocks(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	// RecordBody with zero blocks: a hand-built JSON since the helper
	// always inserts one block.
	bad := `{"record":{"meta":{},"blocks":[]}}`
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/r/s/records/rid", strings.NewReader(bad))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestCreateOrUpdate_RejectsMultipleBlocks(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	// Two blocks: should fail.
	v1 := base64.StdEncoding.EncodeToString([]byte("a"))
	v2 := base64.StdEncoding.EncodeToString([]byte("b"))
	bad := `{"record":{"meta":{},"blocks":[{"value":"` + v1 + `"},{"value":"` + v2 + `"}]}}`
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/r/s/records/rid", strings.NewReader(bad))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestCreateOrUpdate_BadBase64ReturnsBadRequest(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	bad := `{"record":{"meta":{},"blocks":[{"value":"!!!not-base64!!!"}]}}`
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/r/s/records/rid", strings.NewReader(bad))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestPutThenGet_RoundTripsTTL(t *testing.T) {
	mem := newMemStore()
	srv, _ := newTestServer(t, mem)

	// PUT with TTL (~1 hour out).
	ttl := time.Now().Add(time.Hour).Truncate(time.Second)
	encoded := base64.StdEncoding.EncodeToString([]byte("hello"))
	ttlStr := ttl.UTC().Format(time.RFC3339)
	body := `{"record":{"meta":{"ttl":"` + ttlStr + `"},"blocks":[{"value":"` + encoded + `"}]}}`
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/r/s/records/rid", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, _ := http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("put status=%d", resp.StatusCode)
	}

	gotResp, err := http.Get(srv.URL + "/r/s/records/rid")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer gotResp.Body.Close()
	var rb gen.RecordBody
	_ = json.NewDecoder(gotResp.Body).Decode(&rb)
	if rb.Record.Meta.Ttl == nil {
		t.Fatal("TTL not round-tripped")
	}
	if !rb.Record.Meta.Ttl.Equal(ttl) {
		t.Errorf("ttl=%v, want %v", *rb.Record.Meta.Ttl, ttl)
	}
}

func TestStoreErrorPropagatesAs500(t *testing.T) {
	mem := newMemStore()
	mem.putErr = errors.New("backend on fire")
	srv, _ := newTestServer(t, mem)

	body := recordBodyJSON(t, []byte("x"), nil, "")
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/r/s/records/rid", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status=%d, want 500", resp.StatusCode)
	}
	var pd struct{ Detail string `json:"detail"` }
	_ = json.NewDecoder(resp.Body).Decode(&pd)
	if !strings.Contains(pd.Detail, "backend on fire") {
		t.Errorf("detail=%q should carry underlying error", pd.Detail)
	}
}
