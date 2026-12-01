// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func okCheck(_ context.Context) error  { return nil }
func badCheck(_ context.Context) error { return errors.New("dependency down") }

func TestReady_AllPass(t *testing.T) {
	r := New()
	r.Register("db", okCheck)
	r.Register("state", okCheck)

	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	var body response
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if !body.OK {
		t.Error("response OK should be true when all checks pass")
	}
	if len(body.Checks) != 2 {
		t.Errorf("checks count=%d, want 2", len(body.Checks))
	}
}

func TestReady_OneFails(t *testing.T) {
	r := New()
	r.Register("db", okCheck)
	r.Register("state", badCheck)

	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", rec.Code)
	}
	var body response
	_ = json.NewDecoder(rec.Body).Decode(&body)
	if body.OK {
		t.Error("response OK should be false")
	}
	for _, c := range body.Checks {
		if c.Name == "state" {
			if c.OK {
				t.Error("state.OK should be false")
			}
			if !strings.Contains(c.Detail, "dependency down") {
				t.Errorf("state.Detail=%q should carry error", c.Detail)
			}
		}
	}
}

func TestReady_EmptyRegistryStillOK(t *testing.T) {
	r := New()
	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("empty registry should be OK, got %d", rec.Code)
	}
}

func TestRegister_ReplaceSemantics(t *testing.T) {
	r := New()
	r.Register("db", badCheck)
	r.Register("db", okCheck) // replace
	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("replaced check should now pass, got %d", rec.Code)
	}
}

func TestUnregister(t *testing.T) {
	r := New()
	r.Register("db", badCheck)
	r.Register("state", okCheck)
	r.Unregister("db")
	if names := r.Names(); len(names) != 1 || names[0] != "state" {
		t.Errorf("after Unregister names=%v, want [state]", names)
	}
	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("after Unregister bad check, status should be 200, got %d", rec.Code)
	}
}

func TestLive_AlwaysOK(t *testing.T) {
	rec := httptest.NewRecorder()
	LiveHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("LiveHandler status=%d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"alive":true`) {
		t.Errorf("LiveHandler body should mention alive, got %q", rec.Body.String())
	}
}

func TestWithTimeout(t *testing.T) {
	slow := func(ctx context.Context) error {
		select {
		case <-time.After(time.Second):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	wrapped := WithTimeout(20*time.Millisecond, slow)
	err := wrapped(context.Background())
	if err == nil {
		t.Error("WithTimeout-wrapped slow check should error on timeout")
	}
}

func TestChecksRunConcurrently(t *testing.T) {
	r := New()
	const n = 10
	const each = 50 * time.Millisecond
	for i := 0; i < n; i++ {
		r.Register(fmtName(i), func(ctx context.Context) error {
			select {
			case <-time.After(each):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}
	start := time.Now()
	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	// Concurrent: total should be close to `each` (single check time),
	// not n*each. Allow 3x slack for slow CI.
	if elapsed > 3*each {
		t.Errorf("checks appear sequential: elapsed=%v, expected ~%v", elapsed, each)
	}
}

func TestNames_StableOrder(t *testing.T) {
	r := New()
	r.Register("c", okCheck)
	r.Register("a", okCheck)
	r.Register("b", okCheck)
	got := r.Names()
	want := []string{"a", "b", "c"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Names()=%v, want %v", got, want)
			break
		}
	}
}

func fmtName(i int) string {
	return string(rune('a'+i)) + "check"
}

// ---------------------------------------------------------------------
// The 10k-cp readiness defect, pinned.
// ---------------------------------------------------------------------

// A check that IGNORES ctx must not hang the probe. This is the exact
// shape of the SMF's N4 check (a PFCP exchange with its own ~9s retry
// budget): the old implementation wg.Wait()ed for it and the handler
// never answered, so the kubelet's 1s probe timed out and all three SMF
// replicas left the Service endpoints.
func TestReadyHandler_CtxIgnoringCheckCannotHangTheProbe(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	r := New()
	r.Budget = 50 * time.Millisecond
	r.Register("n4-style", func(context.Context) error {
		<-release // never returns during the test — ctx deliberately ignored
		return nil
	})

	start := time.Now()
	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Fatalf("probe took %s — a ctx-ignoring check hung the handler", elapsed)
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (the critical check did not answer)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "timed out") {
		t.Fatalf("body should say the check timed out, got %s", rec.Body.String())
	}
}

// Successive probes must not each launch a new copy of a check that is
// still running. That accumulation ("each 5s probe started another 9s
// exchange") is why the SMF could not recover without a restart.
func TestReadyHandler_SingleFlightStopsThePileUp(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var launched atomic.Int32

	r := New()
	r.Budget = 20 * time.Millisecond
	r.Register("slow", func(context.Context) error {
		launched.Add(1)
		<-release
		return nil
	})

	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
	}
	if got := launched.Load(); got != 1 {
		t.Fatalf("check launched %d times across 5 probes, want 1 (single-flight)", got)
	}
}

// A failing DEPENDENCY must be reported but must NOT make the NF
// NotReady. Readiness controls Service endpoint membership, so gating
// it on a peer turns one NF's fault into several NFs' outage — the
// ausf->udm->udr chain being the worst case.
func TestReadyHandler_FailingDependencyDoesNotGateReadiness(t *testing.T) {
	r := New()
	r.Register("own-store", func(context.Context) error { return nil })
	r.RegisterDependency("peer-udm", func(context.Context) error {
		return errors.New("connection refused")
	})

	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 — a peer being down must not withdraw this NF", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "peer-udm") || !strings.Contains(body, "connection refused") {
		t.Fatalf("the failing dependency must still be REPORTED, got %s", body)
	}
}

// A failing CRITICAL check still 503s — the narrowing must not make
// readiness meaningless.
func TestReadyHandler_FailingCriticalStill503s(t *testing.T) {
	r := New()
	r.Register("own-store", func(context.Context) error { return errors.New("db down") })
	r.RegisterDependency("peer", func(context.Context) error { return nil })

	rec := httptest.NewRecorder()
	r.ReadyHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}
