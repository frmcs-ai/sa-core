// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func newTestPM(t *testing.T) (*SessionPM, *prometheus.Registry) {
	t.Helper()
	reg := prometheus.NewRegistry()
	return NewSessionPM(reg), reg
}

// find returns the value of the first sample of metric `name` whose
// labels contain every kv in want.
func find(t *testing.T, reg *prometheus.Registry, name string, want map[string]string) float64 {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range fams {
		if !strings.Contains(f.GetName(), name) {
			continue
		}
		for _, m := range f.GetMetric() {
			ok := true
			for k, v := range want {
				got := ""
				for _, l := range m.GetLabel() {
					if l.GetName() == k {
						got = l.GetValue()
					}
				}
				if got != v {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			switch {
			case m.GetCounter() != nil:
				return m.GetCounter().GetValue()
			case m.GetGauge() != nil:
				return m.GetGauge().GetValue()
			case m.GetHistogram() != nil:
				return float64(m.GetHistogram().GetSampleCount())
			}
		}
	}
	return 0
}

func TestEstablishSuccessCountsAndRaisesTheLevel(t *testing.T) {
	p, reg := newTestPM(t)
	rec := httptest.NewRecorder()
	w, done := observe(p.Establish, p.Active, +1, rec)
	w.WriteHeader(http.StatusCreated)
	done()

	if got := find(t, reg, "pdu_session_establishment_attempts_total", nil); got != 1 {
		t.Fatalf("attempts=%v want 1", got)
	}
	if got := find(t, reg, "pdu_session_establishment_success_total", nil); got != 1 {
		t.Fatalf("success=%v want 1", got)
	}
	if got := find(t, reg, "active_pdu_sessions", nil); got != 1 {
		t.Fatalf("active=%v want 1", got)
	}
}

// THE MEASUREMENT THAT WAS MISSING. The 1M PDU phase stalled on an
// exhausted UE IP pool and the SMF logged nothing; the failure had a
// cause and nothing counted it.
func TestEstablishFailureIsCountedWithItsCause(t *testing.T) {
	p, reg := newTestPM(t)
	h := &Handlers{}
	rec := httptest.NewRecorder()
	w, done := observe(p.Establish, p.Active, +1, rec)
	h.writeProblem(w, http.StatusInternalServerError,
		"IP_ADDRESS_ALLOCATION_FAILURE", "pool exhausted")
	done()

	if got := find(t, reg, "pdu_session_establishment_success_total", nil); got != 0 {
		t.Fatalf("a rejected establishment counted as success (%v)", got)
	}
	if got := find(t, reg, "pdu_session_establishment_failures_total",
		map[string]string{"cause": "IP_ADDRESS_ALLOCATION_FAILURE"}); got != 1 {
		t.Fatalf("failure not counted under its cause: %v", got)
	}
	// A failed establishment must NOT raise the active level, or the
	// gauge drifts away from reality one lost session at a time.
	if got := find(t, reg, "active_pdu_sessions", nil); got != 0 {
		t.Fatalf("active=%v after a FAILED establish, want 0", got)
	}
}

func TestReleaseLowersTheLevel(t *testing.T) {
	p, reg := newTestPM(t)
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		w, done := observe(p.Establish, p.Active, +1, rec)
		w.WriteHeader(http.StatusCreated)
		done()
	}
	rec := httptest.NewRecorder()
	w, done := observe(p.Release, p.Active, -1, rec)
	w.WriteHeader(http.StatusNoContent)
	done()

	if got := find(t, reg, "active_pdu_sessions", nil); got != 2 {
		t.Fatalf("active=%v want 2 (3 established, 1 released)", got)
	}
	if got := find(t, reg, "pdu_session_release_success_total", nil); got != 1 {
		t.Fatalf("release success=%v want 1", got)
	}
}

// A handler that returns non-2xx WITHOUT a problem body must still be
// counted as a failure. Counting it as success is the failure mode that
// makes a dashboard show 100% while the phase is dead.
func TestNonProblemFailureIsNotCountedAsSuccess(t *testing.T) {
	p, reg := newTestPM(t)
	rec := httptest.NewRecorder()
	w, done := observe(p.Establish, p.Active, +1, rec)
	w.WriteHeader(http.StatusServiceUnavailable)
	done()

	if got := find(t, reg, "pdu_session_establishment_success_total", nil); got != 0 {
		t.Fatalf("503 counted as success (%v)", got)
	}
	if got := find(t, reg, "pdu_session_establishment_attempts_total", nil); got != 1 {
		t.Fatalf("attempts=%v want 1", got)
	}
}

// An implicit 200 (body written, WriteHeader never called) is a success
// and must not be mistaken for "no status" and counted as an error.
func TestImplicitOKIsSuccess(t *testing.T) {
	p, reg := newTestPM(t)
	rec := httptest.NewRecorder()
	w, done := observe(p.Establish, p.Active, +1, rec)
	_, _ = w.Write([]byte(`{}`))
	done()

	if got := find(t, reg, "pdu_session_establishment_success_total", nil); got != 1 {
		t.Fatalf("implicit 200 not counted as success (%v)", got)
	}
}

// The cause label must stay bounded: at 1M sessions an unbounded label
// is 1M series and the scrape itself becomes the outage.
func TestUnknownCauseIsBounded(t *testing.T) {
	p, reg := newTestPM(t)
	h := &Handlers{}
	rec := httptest.NewRecorder()
	w, done := observe(p.Establish, p.Active, +1, rec)
	h.writeProblem(w, http.StatusBadRequest, "supi-imsi-001015500000123-garbage", "junk")
	done()

	if got := find(t, reg, "pdu_session_establishment_failures_total",
		map[string]string{"cause": "supi-imsi-001015500000123-garbage"}); got != 0 {
		t.Fatal("an unbounded cause label was admitted")
	}
	if got := find(t, reg, "pdu_session_establishment_failures_total",
		map[string]string{"cause": "other"}); got != 1 {
		t.Fatalf("unknown cause not folded into 'other': %v", got)
	}
}

func TestNilProcedureAndPopulationAreSafe(t *testing.T) {
	rec := httptest.NewRecorder()
	w, done := observe(nil, nil, +1, rec)
	w.WriteHeader(http.StatusCreated)
	done() // must not panic
}

func TestHandlersWithoutPMDoesNotPanic(t *testing.T) {
	h := &Handlers{}
	if h.pm != nil {
		t.Fatal("expected nil pm")
	}
	rec := httptest.NewRecorder()
	h.writeProblem(rec, http.StatusBadRequest, causeBadParam, "no pm attached")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d", rec.Code)
	}
}

var _ = dto.MetricFamily{}
