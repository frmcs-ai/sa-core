// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestModel_NoNilSlices(t *testing.T) {
	// Every slice field must marshal as [] (not null) so the SPA's
	// .filter/.map never hit a null.
	srv := New()
	rr := httptest.NewRecorder()
	srv.Router().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/model", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/model = %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "null") {
		t.Errorf("model JSON contains null (a nil slice leaked): %s", rr.Body.String()[:200])
	}
	var m struct{ Blocks []Block }
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Blocks) < 20 {
		t.Errorf("want the full NF catalogue, got %d blocks", len(m.Blocks))
	}
}

func TestConfigWrite_And_ReadOnly(t *testing.T) {
	srv := New()
	r := srv.Router()

	// editable write succeeds and persists
	put := func(body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/nfs/amf/config", strings.NewReader(body))
		r.ServeHTTP(rr, req)
		return rr
	}
	if rr := put(`{"key":"LOG_LEVEL","value":"debug"}`); rr.Code != http.StatusOK {
		t.Fatalf("editable PUT = %d, want 200", rr.Code)
	}
	// read-only key is rejected
	if rr := put(`{"key":"STATE_BACKEND","value":"x"}`); rr.Code != http.StatusForbidden {
		t.Errorf("read-only PUT = %d, want 403", rr.Code)
	}
	// value persisted
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/nfs/amf", nil))
	var b Block
	_ = json.Unmarshal(rr.Body.Bytes(), &b)
	for _, c := range b.Config {
		if c.Key == "LOG_LEVEL" && c.Value != "debug" {
			t.Errorf("LOG_LEVEL not persisted: %q", c.Value)
		}
	}
}

func TestClearAlarm_RecoversStatus(t *testing.T) {
	srv := New()
	r := srv.Router()
	// UPF starts degraded with alarm upf-1.
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/nfs/upf/alarms/upf-1/clear", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("clear alarm = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/nfs/upf", nil))
	var b Block
	_ = json.Unmarshal(rr.Body.Bytes(), &b)
	if b.Status != "up" {
		t.Errorf("UPF status after clearing its only alarm = %q, want up", b.Status)
	}
}
