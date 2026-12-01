// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/oam/logger"
)

func newControlled(t *testing.T) (*slog.Logger, *logger.Controller, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	l, ctrl := logger.NewWithControl(logger.Config{
		Level:      slog.LevelInfo,
		Format:     logger.FormatJSON,
		Out:        &out,
		BufferSize: 128,
		Service:    "test-nf",
		AdminToken: "test-admin-token",
	})
	return l, ctrl, &out
}

// TestDynamicLevel proves the global level can be raised and lowered at
// runtime and takes effect immediately.
func TestDynamicLevel(t *testing.T) {
	l, ctrl, out := newControlled(t)

	l.Debug("suppressed") // below INFO
	if strings.Contains(out.String(), "suppressed") {
		t.Fatal("DEBUG record emitted at INFO level")
	}
	if !ctrl.SetLevel("debug") {
		t.Fatal("SetLevel(debug) failed")
	}
	l.Debug("now-visible")
	if !strings.Contains(out.String(), "now-visible") {
		t.Fatal("DEBUG record not emitted after level raised to debug")
	}
	ctrl.SetLevel("warn")
	out.Reset()
	l.Info("suppressed-again")
	if strings.Contains(out.String(), "suppressed-again") {
		t.Fatal("INFO record emitted at WARN level")
	}
}

// TestPerComponentLevel proves a single component can be raised to DEBUG
// while the global level stays INFO, without affecting other components.
func TestPerComponentLevel(t *testing.T) {
	l, ctrl, out := newControlled(t)
	amf := l.With("component", "amf.gmm")
	smf := l.With("component", "smf")

	ctrl.SetComponentLevel("amf.gmm", "debug")

	amf.Debug("amf-debug")
	smf.Debug("smf-debug")

	s := out.String()
	if !strings.Contains(s, "amf-debug") {
		t.Fatal("amf.gmm DEBUG not emitted despite component override")
	}
	if strings.Contains(s, "smf-debug") {
		t.Fatal("smf DEBUG emitted despite no override (global is INFO)")
	}

	ctrl.ClearComponentLevel("amf.gmm")
	out.Reset()
	amf.Debug("amf-debug-2")
	if strings.Contains(out.String(), "amf-debug-2") {
		t.Fatal("amf.gmm DEBUG still emitted after override cleared")
	}
}

// TestRingBuffer_Recent proves the buffer captures redacted records and
// filters by component / trace / level / after-seq.
func TestRingBuffer_Recent(t *testing.T) {
	l, ctrl, _ := newControlled(t)
	amf := l.With("component", "amf")

	ctx := logger.WithTrace(context.Background(), "trace-xyz")
	amf.InfoContext(ctx, "first", "supi", "imsi-1")
	amf.WarnContext(ctx, "second")
	l.With("component", "smf").Info("other")

	all := ctrl.Recent(logger.RecentFilter{})
	if len(all) != 3 {
		t.Fatalf("buffer has %d entries, want 3", len(all))
	}
	// PII must be redacted in the buffer.
	for _, e := range all {
		if v, ok := e.Attrs["supi"]; ok {
			if s, _ := v.(string); s == "imsi-1" {
				t.Fatal("buffer retained un-redacted SUPI")
			}
		}
	}
	// Component filter.
	amfOnly := ctrl.Recent(logger.RecentFilter{Component: "amf"})
	if len(amfOnly) != 2 {
		t.Fatalf("component=amf returned %d, want 2", len(amfOnly))
	}
	// Trace filter.
	traced := ctrl.Recent(logger.RecentFilter{TraceID: "trace-xyz"})
	if len(traced) != 2 {
		t.Fatalf("trace filter returned %d, want 2", len(traced))
	}
	// Level filter.
	warns := ctrl.Recent(logger.RecentFilter{MinLevel: slog.LevelWarn})
	if len(warns) != 1 || warns[0].Message != "second" {
		t.Fatalf("level>=warn returned %d, want 1 (second)", len(warns))
	}
	// after-seq resumption.
	after := ctrl.Recent(logger.RecentFilter{AfterSeq: all[0].Seq})
	if len(after) != 2 {
		t.Fatalf("after-seq returned %d, want 2", len(after))
	}
}

// TestRingBuffer_DropOldest proves the ring overwrites the oldest entry
// when full and counts the drop.
func TestRingBuffer_DropOldest(t *testing.T) {
	var out bytes.Buffer
	l, ctrl := logger.NewWithControl(logger.Config{Level: slog.LevelInfo, Out: &out, BufferSize: 4})
	for i := 0; i < 10; i++ {
		l.Info("msg", "i", i)
	}
	entries := ctrl.Recent(logger.RecentFilter{})
	if len(entries) != 4 {
		t.Fatalf("buffer holds %d, want 4 (capacity)", len(entries))
	}
	// The retained window must be the most recent 4 (i=6..9). The
	// buffer holds the in-process value (int64), not the JSON view.
	if got, _ := entries[0].Attrs["i"].(int64); got != 6 {
		t.Fatalf("oldest retained i=%v, want 6", entries[0].Attrs["i"])
	}
	_, _, dropped, _ := ctrl.BufferStats()
	if dropped != 6 {
		t.Fatalf("dropped=%d, want 6", dropped)
	}
}

// TestAdminHandler drives the debug HTTP surface end to end.
func TestAdminHandler(t *testing.T) {
	l, ctrl, _ := newControlled(t)
	srv := httptest.NewServer(http.StripPrefix("/debug/log", ctrl.AdminHandler()))
	defer srv.Close()
	base := srv.URL + "/debug/log"

	// Administration is closed by default without a valid bearer token.
	unauthorized, _ := http.NewRequest(http.MethodGet, base+"/stats", nil)
	unauthorizedResp, err := http.DefaultClient.Do(unauthorized)
	if err != nil {
		t.Fatalf("unauthorized GET: %v", err)
	}
	_ = unauthorizedResp.Body.Close()
	if unauthorizedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized status=%d, want 401", unauthorizedResp.StatusCode)
	}

	// PUT /level → debug.
	putResp, err := doPut(base+"/level", `{"level":"debug"}`)
	if err != nil || putResp != http.StatusOK {
		t.Fatalf("PUT /level: status=%d err=%v", putResp, err)
	}
	if ctrl.Level() != slog.LevelDebug {
		t.Fatalf("level not applied: %v", ctrl.Level())
	}

	// PUT /level/{component}.
	if st, _ := doPut(base+"/level/amf.gmm", `{"level":"warn"}`); st != http.StatusOK {
		t.Fatalf("PUT component level: status=%d", st)
	}
	if ctrl.ComponentLevels()["amf.gmm"] != "warn" {
		t.Fatalf("component override not applied: %v", ctrl.ComponentLevels())
	}

	// Emit some records, then GET /logs.
	l.Info("hello", "k", "v")
	getReq, _ := http.NewRequest(http.MethodGet, base+"/logs?limit=10", nil)
	getReq.Header.Set("Authorization", "Bearer test-admin-token")
	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET /logs: %v", err)
	}
	var body struct {
		Entries []logger.Entry `json:"entries"`
		Buffer  map[string]any `json:"buffer"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if len(body.Entries) == 0 {
		t.Fatal("GET /logs returned no entries")
	}

	// POST /logs/clear.
	clearReq, _ := http.NewRequest(http.MethodPost, base+"/logs/clear", nil)
	clearReq.Header.Set("Authorization", "Bearer test-admin-token")
	clr, err := http.DefaultClient.Do(clearReq)
	if err != nil {
		t.Fatalf("POST /logs/clear: %v", err)
	}
	_ = clr.Body.Close()
	if got := ctrl.Recent(logger.RecentFilter{}); len(got) != 0 {
		t.Fatalf("buffer not cleared: %d entries", len(got))
	}

	// Bad level rejected.
	if st, _ := doPut(base+"/level", `{"level":"loud"}`); st != http.StatusBadRequest {
		t.Fatalf("bad level: status=%d, want 400", st)
	}
}

func doPut(url, body string) (int, error) {
	req, _ := http.NewRequest(http.MethodPut, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-admin-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// TestTraceMiddleware threads a trace id through the request context and
// correlates handler logs by it.
func TestTraceMiddleware(t *testing.T) {
	l, ctrl, _ := newControlled(t)
	h := logger.TraceMiddleware(l)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.InfoContext(r.Context(), "handling", "component", "test")
		w.WriteHeader(http.StatusTeapot)
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/foo")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	tid := resp.Header.Get(logger.TraceHeader)
	_ = resp.Body.Close()
	if tid == "" {
		t.Fatal("no trace id echoed in response header")
	}
	// The handler log + the access log both carry the trace id.
	traced := ctrl.Recent(logger.RecentFilter{TraceID: tid})
	if len(traced) < 2 {
		t.Fatalf("trace %s correlated %d records, want >= 2 (handler + access log)", tid, len(traced))
	}
}
