// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package state_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudsf_datarepository"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// recordedRequest captures one inbound request the fake UDSF received.
type recordedRequest struct {
	Method      string
	Path        string
	EscapedPath string
	ContentType string
	Body        []byte
}

// fakeUDSF mimics the Nudsf-DR HTTP surface enough to test the
// platform/state client. Tests set the response knobs before issuing
// the call; the last received request is exposed via Last().
type fakeUDSF struct {
	srv  *httptest.Server
	last atomic.Pointer[recordedRequest]

	statusCode int
	respBody   []byte
	respCT     string
}

func newFakeUDSF(t *testing.T) *fakeUDSF {
	t.Helper()
	f := &fakeUDSF{statusCode: http.StatusNoContent}
	f.srv = httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.last.Store(&recordedRequest{
			Method:      r.Method,
			Path:        r.URL.Path,
			EscapedPath: r.URL.EscapedPath(),
			ContentType: r.Header.Get("Content-Type"),
			Body:        body,
		})
		if f.respCT != "" {
			w.Header().Set("Content-Type", f.respCT)
		}
		w.WriteHeader(f.statusCode)
		if len(f.respBody) > 0 {
			_, _ = w.Write(f.respBody)
		}
	})))
	t.Cleanup(f.srv.Close)
	return f
}

func newClient(t *testing.T, endpoint string) *state.Client {
	t.Helper()
	c, err := state.New(state.Config{
		Endpoint:        endpoint,
		APIVersion:      "v1",
		RequestTimeout:  2 * time.Second,
		DialTimeout:     time.Second,
		IdleConnTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	return c
}

// recordBodyJSON marshals a gen.RecordBody for the test fake server
// to emit on GET responses.
func recordBodyJSON(t *testing.T, body []byte, tags map[string][]string, schemaID string, ttl time.Time) []byte {
	t.Helper()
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
	if !ttl.IsZero() {
		t := ttl
		rec.Meta.Ttl = &t
	}
	blob, err := json.Marshal(gen.RecordBody{Record: rec})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return blob
}

func TestPutRecord_BuildsCorrectURLAndJSONBody(t *testing.T) {
	srv := newFakeUDSF(t)
	srv.statusCode = http.StatusCreated
	c := newClient(t, srv.srv.URL)

	err := c.PutRecord(context.Background(), "amf", "ue-ctx", "supi-001010000000001", state.Record{
		Body:        []byte(`{"sup":"value"}`),
		ContentType: "application/json",
		SchemaID:    "amf-ctx-v1",
		Tags:        map[string][]string{"nf": {"amf"}},
	})
	if err != nil {
		t.Fatalf("PutRecord: %v", err)
	}

	got := srv.last.Load()
	if got == nil {
		t.Fatal("server received no request")
	}
	if got.Method != http.MethodPut {
		t.Errorf("method=%s, want PUT", got.Method)
	}
	wantPath := "/nudsf-dr/v1/amf/ue-ctx/records/supi-001010000000001"
	if got.Path != wantPath {
		t.Errorf("path=%q, want %q", got.Path, wantPath)
	}
	if !strings.Contains(got.ContentType, "application/json") {
		t.Errorf("Content-Type=%q, want application/json", got.ContentType)
	}
	// Body should be a RecordBody JSON with our payload inside a single
	// Block.value (which oapi base64-encodes during marshal).
	var rb gen.RecordBody
	if err := json.Unmarshal(got.Body, &rb); err != nil {
		t.Fatalf("decode posted body: %v", err)
	}
	if rb.Record.Blocks == nil || len(*rb.Record.Blocks) != 1 {
		t.Fatal("posted body should contain exactly one block")
	}
	if string((*rb.Record.Blocks)[0].Value) != `{"sup":"value"}` {
		t.Errorf("block.value=%q, want the payload", (*rb.Record.Blocks)[0].Value)
	}
	if rb.Record.Meta.SchemaId == nil || *rb.Record.Meta.SchemaId != "amf-ctx-v1" {
		t.Error("SchemaID not propagated")
	}
	if rb.Record.Meta.Tags == nil || (*rb.Record.Meta.Tags)["nf"][0] != "amf" {
		t.Errorf("Tags not propagated; got %+v", rb.Record.Meta.Tags)
	}
}

func TestPutRecord_ErrorOnNon2xx(t *testing.T) {
	srv := newFakeUDSF(t)
	srv.statusCode = http.StatusInternalServerError
	srv.respCT = "application/problem+json"
	srv.respBody = []byte(`{"status":500,"cause":"DATABASE_INCONSISTENCY","detail":"unable to write"}`)
	c := newClient(t, srv.srv.URL)
	err := c.PutRecord(context.Background(), "r", "s", "rid", state.Record{Body: []byte("x")})
	if err == nil {
		t.Fatal("expected error")
	}
	var herr *state.HTTPError
	if !errors.As(err, &herr) {
		t.Fatalf("error type=%T, want *state.HTTPError", err)
	}
	if herr.StatusCode != 500 {
		t.Errorf("status=%d, want 500", herr.StatusCode)
	}
	if herr.Cause != "DATABASE_INCONSISTENCY" {
		t.Errorf("cause=%q, want DATABASE_INCONSISTENCY", herr.Cause)
	}
	if !strings.Contains(herr.Detail, "unable to write") {
		t.Errorf("detail=%q should carry the cause text", herr.Detail)
	}
}

func TestGetRecord_OKRoundTrip(t *testing.T) {
	srv := newFakeUDSF(t)
	srv.statusCode = http.StatusOK
	srv.respCT = "application/json"
	ttl := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	srv.respBody = recordBodyJSON(t,
		[]byte("payload-bytes"),
		map[string][]string{"nf": {"amf"}},
		"amf-ctx-v1",
		ttl,
	)
	c := newClient(t, srv.srv.URL)

	rec, err := c.GetRecord(context.Background(), "r", "s", "rid")
	if err != nil {
		t.Fatalf("GetRecord: %v", err)
	}
	if string(rec.Body) != "payload-bytes" {
		t.Errorf("Body=%q, want payload-bytes", rec.Body)
	}
	if rec.SchemaID != "amf-ctx-v1" {
		t.Errorf("SchemaID=%q, want amf-ctx-v1", rec.SchemaID)
	}
	if got := rec.Tags["nf"]; len(got) != 1 || got[0] != "amf" {
		t.Errorf("Tags[nf]=%v, want [amf]", got)
	}
	if !rec.TTL.Equal(ttl) {
		t.Errorf("TTL=%v, want %v", rec.TTL, ttl)
	}
}

func TestGetRecord_NotFound(t *testing.T) {
	srv := newFakeUDSF(t)
	srv.statusCode = http.StatusNotFound
	srv.respCT = "application/problem+json"
	srv.respBody = []byte(`{"status":404,"cause":"RECORD_NOT_FOUND"}`)
	c := newClient(t, srv.srv.URL)
	_, err := c.GetRecord(context.Background(), "r", "s", "rid")
	if !errors.Is(err, state.ErrNotFound) {
		t.Errorf("err=%v, want ErrNotFound", err)
	}
}

func TestDeleteRecord_OKAndIdempotent(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusNoContent, http.StatusNotFound} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			srv := newFakeUDSF(t)
			srv.statusCode = code
			c := newClient(t, srv.srv.URL)
			if err := c.DeleteRecord(context.Background(), "r", "s", "rid"); err != nil {
				t.Errorf("DeleteRecord(status %d): %v", code, err)
			}
		})
	}
}

func TestDeleteRecord_PropagatesOtherErrors(t *testing.T) {
	srv := newFakeUDSF(t)
	srv.statusCode = http.StatusForbidden
	srv.respCT = "application/problem+json"
	srv.respBody = []byte(`{"status":403,"cause":"AUTHENTICATION_FAILURE"}`)
	c := newClient(t, srv.srv.URL)
	err := c.DeleteRecord(context.Background(), "r", "s", "rid")
	if err == nil {
		t.Fatal("expected error on 403")
	}
	var herr *state.HTTPError
	if !errors.As(err, &herr) {
		t.Fatalf("type=%T, want *HTTPError", err)
	}
	if herr.StatusCode != 403 {
		t.Errorf("status=%d, want 403", herr.StatusCode)
	}
}

func TestEmptyIDsAreRejected(t *testing.T) {
	srv := newFakeUDSF(t)
	c := newClient(t, srv.srv.URL)
	cases := []struct{ realm, storage, rid string }{
		{"", "s", "r"},
		{"r", "", "r"},
		{"r", "s", ""},
	}
	for _, tc := range cases {
		if err := c.PutRecord(context.Background(), tc.realm, tc.storage, tc.rid, state.Record{}); err == nil {
			t.Errorf("PutRecord(%q,%q,%q) should reject empty id", tc.realm, tc.storage, tc.rid)
		}
	}
}

func TestSpecialCharsInIDsAreEscaped(t *testing.T) {
	srv := newFakeUDSF(t)
	srv.statusCode = http.StatusCreated
	c := newClient(t, srv.srv.URL)
	tricky := "imsi-001/01:weird?"
	if err := c.PutRecord(context.Background(), "r", "s", tricky, state.Record{Body: []byte("x")}); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}
	got := srv.last.Load()
	if got == nil {
		t.Fatal("no request captured")
	}
	wantEscaped := url.PathEscape(tricky)
	if !strings.Contains(got.EscapedPath, wantEscaped) {
		t.Errorf("EscapedPath=%q should contain %q", got.EscapedPath, wantEscaped)
	}
}

func TestCheck_BeforeStart(t *testing.T) {
	c, err := state.New(state.Config{
		Endpoint:        "http://localhost:9999",
		APIVersion:      "v1",
		RequestTimeout:  time.Second,
		DialTimeout:     time.Second,
		IdleConnTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Check(context.Background()); !errors.Is(err, state.ErrNotStarted) {
		t.Errorf("Check before Start=%v, want ErrNotStarted", err)
	}
}

func TestStartFailsOnUnreachable(t *testing.T) {
	c, err := state.New(state.Config{
		Endpoint:        "http://127.0.0.1:1",
		APIVersion:      "v1",
		RequestTimeout:  200 * time.Millisecond,
		DialTimeout:     200 * time.Millisecond,
		IdleConnTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Start(context.Background()); err == nil {
		t.Error("Start should fail when UDSF is unreachable")
	}
}

func TestStart_FailedProbeIsRetryable(t *testing.T) {
	var probes atomic.Int32
	firstProbe := make(chan struct{})
	srv := httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if probes.Add(1) == 1 {
			close(firstProbe)
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	defer srv.Close()

	c, err := state.New(state.Config{
		Endpoint:        srv.URL,
		APIVersion:      "v1",
		RequestTimeout:  time.Second,
		DialTimeout:     time.Second,
		IdleConnTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err = c.Start(ctx)
	cancel()
	if err == nil {
		t.Fatal("first Start should fail when its UDSF probe times out")
	}
	select {
	case <-firstProbe:
	default:
		t.Fatal("first Start did not reach the UDSF probe")
	}
	if err := c.Check(context.Background()); !errors.Is(err, state.ErrNotStarted) {
		t.Fatalf("Check after failed Start = %v, want ErrNotStarted", err)
	}
	if c.Pool() != nil {
		t.Fatal("failed Start published a saturation pool")
	}

	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("retry Start after UDSF recovery: %v", err)
	}
	defer func() { _ = c.Stop(context.Background()) }()
	if c.Pool() == nil {
		t.Fatal("successful retry did not publish a saturation pool")
	}
	if got := probes.Load(); got != 2 {
		t.Fatalf("probe count = %d, want 2", got)
	}
}

func TestStopIsIdempotent(t *testing.T) {
	srv := newFakeUDSF(t)
	c, _ := state.New(state.Config{
		Endpoint:        srv.srv.URL,
		APIVersion:      "v1",
		RequestTimeout:  time.Second,
		DialTimeout:     time.Second,
		IdleConnTimeout: time.Second,
	})
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := c.Stop(context.Background()); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if c.Pool() != nil {
		t.Fatal("Stop should clear the saturation pool")
	}
	if err := c.Stop(context.Background()); err != nil {
		t.Errorf("second Stop should be no-op, got %v", err)
	}
	if err := c.PutRecord(context.Background(), "r", "s", "rid", state.Record{}); !errors.Is(err, state.ErrNotStarted) {
		t.Errorf("ops after Stop should return ErrNotStarted, got %v", err)
	}
}

func TestStartTwiceErrors(t *testing.T) {
	srv := newFakeUDSF(t)
	c, _ := state.New(state.Config{
		Endpoint:        srv.srv.URL,
		APIVersion:      "v1",
		RequestTimeout:  time.Second,
		DialTimeout:     time.Second,
		IdleConnTimeout: time.Second,
	})
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	defer func() { _ = c.Stop(context.Background()) }()
	if err := c.Start(context.Background()); err == nil {
		t.Error("second Start should error")
	}
}

func TestContextDeadlineRespected(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	srv := httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			select {
			case <-hang:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	defer srv.Close()

	c, _ := state.New(state.Config{
		Endpoint:        srv.URL,
		APIVersion:      "v1",
		RequestTimeout:  5 * time.Second,
		DialTimeout:     time.Second,
		IdleConnTimeout: time.Second,
	})
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = c.Stop(context.Background()) }()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.GetRecord(ctx, "r", "s", "rid")
	elapsed := time.Since(start)
	if err == nil {
		t.Error("expected ctx-cancel error on hung GET")
	}
	if elapsed > 2*time.Second {
		t.Errorf("ctx cancel took %v, expected ~100ms", elapsed)
	}
}
