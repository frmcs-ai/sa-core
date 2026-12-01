// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gui

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// fakeNF serves /readyz + /metrics like a real NF management endpoint.
func fakeNF(ready bool, checkOK bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz":
			w.Header().Set("Content-Type", "application/json")
			code := http.StatusOK
			if !ready {
				code = http.StatusServiceUnavailable
			}
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     ready,
				"checks": []map[string]any{{"name": "udsf", "ok": checkOK, "detail": "dial timeout"}},
			})
		case "/metrics":
			io.WriteString(w, "# HELP go_goroutines Number of goroutines.\n"+
				"# TYPE go_goroutines gauge\n"+
				"go_goroutines 42\n"+
				"process_resident_memory_bytes 1.048576e+07\n"+
				"fivegc_nf_load{nf_type=\"AMF\"} 63\n")
		}
	}))
}

func hostPort(t *testing.T, s *httptest.Server) (string, string) {
	t.Helper()
	u, _ := url.Parse(s.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	return host, port
}

func amfBlock(t *testing.T, srv *Server) Block {
	t.Helper()
	rr := httptest.NewRecorder()
	srv.Router().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/nfs/amf", nil))
	var b Block
	if err := json.Unmarshal(rr.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPoller_FoldsLiveData(t *testing.T) {
	ts := fakeNF(true, true)
	defer ts.Close()
	host, port := hostPort(t, ts)

	srv := New()
	p := NewPoller(srv, PollConfig{
		ProbePort: port, MetricsPort: port, Timeout: 500 * time.Millisecond,
		Overrides: map[string]string{"amf": host},
	})
	srv.SetPoller(p)
	p.PollOnce(context.Background())

	b := amfBlock(t, srv)
	if b.Live == nil || b.Live.Source != "live" || !b.Live.OK {
		t.Fatalf("live not folded: %+v", b.Live)
	}
	if b.Status != "up" {
		t.Errorf("status = %q, want up", b.Status)
	}
	got := map[string]string{}
	for _, k := range b.KPIs {
		got[k.Name] = k.Value
	}
	if got["Goroutines"] != "42" {
		t.Errorf("Goroutines = %q, want 42", got["Goroutines"])
	}
	if got["Resident memory"] != "10.0" {
		t.Errorf("Resident memory = %q, want 10.0 MiB", got["Resident memory"])
	}
	if got["nf_load"] != "63.0" {
		t.Errorf("nf_load = %q, want 63.0", got["nf_load"])
	}
}

func TestPoller_DegradedAndUnreachable(t *testing.T) {
	// readyz says not-ok with a failing check → degraded + alarm.
	ts := fakeNF(false, false)
	defer ts.Close()
	host, port := hostPort(t, ts)
	srv := New()
	p := NewPoller(srv, PollConfig{ProbePort: port, MetricsPort: port, Timeout: 500 * time.Millisecond,
		Overrides: map[string]string{"amf": host}})
	p.PollOnce(context.Background())
	b := amfBlock(t, srv)
	if b.Status != "degraded" {
		t.Errorf("failing check → status %q, want degraded", b.Status)
	}
	if len(b.Alarms) == 0 || b.Alarms[0].Severity != "major" {
		t.Errorf("expected a major readiness alarm, got %+v", b.Alarms)
	}

	// unreachable host → down + critical alarm.
	srv2 := New()
	p2 := NewPoller(srv2, PollConfig{ProbePort: "1", MetricsPort: "1", Timeout: 300 * time.Millisecond,
		Overrides: map[string]string{"amf": "127.0.0.1"}})
	p2.PollOnce(context.Background())
	b2 := amfBlock(t, srv2)
	if b2.Status != "down" {
		t.Errorf("unreachable → status %q, want down", b2.Status)
	}
	if b2.Live == nil || b2.Live.OK {
		t.Errorf("unreachable should set Live.OK=false: %+v", b2.Live)
	}
}
