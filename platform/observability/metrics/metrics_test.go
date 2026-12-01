// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestNew_PreloadsRuntimeCollectors(t *testing.T) {
	r := New()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	body := rec.Body.String()
	// go_goroutines is emitted by the Go collector; process_cpu_seconds_total
	// by the Process collector. Their presence proves both are wired in.
	for _, marker := range []string{"go_goroutines", "process_cpu_seconds_total"} {
		if !strings.Contains(body, marker) {
			t.Errorf("/metrics output missing %s collector", marker)
		}
	}
}

func TestRegistry_RegisterCustomMetric(t *testing.T) {
	r := New()
	counter := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "mmt_test_events_total",
		Help: "test counter",
	})
	r.MustRegister(counter)
	counter.Add(3)

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "mmt_test_events_total 3") {
		t.Errorf("custom metric not in /metrics output:\n%s", body)
	}
}

func TestRegistry_LabelledMetric(t *testing.T) {
	r := New()
	cv := prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "mmt_test_proc_total", Help: "test counter vec"},
		[]string{"op"},
	)
	r.MustRegister(cv)
	cv.WithLabelValues("attach").Inc()
	cv.WithLabelValues("detach").Inc()
	cv.WithLabelValues("detach").Inc()

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `mmt_test_proc_total{op="attach"} 1`) {
		t.Errorf("attach=1 missing:\n%s", body)
	}
	if !strings.Contains(body, `mmt_test_proc_total{op="detach"} 2`) {
		t.Errorf("detach=2 missing:\n%s", body)
	}
}
