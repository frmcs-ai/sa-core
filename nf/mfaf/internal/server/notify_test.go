// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nmfaf_3dadatamanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/mfaf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// memState is an in-memory server.StateClient.
type memState struct {
	mu sync.Mutex
	m  map[string]state.Record
}

func newMemState() *memState                  { return &memState{m: map[string]state.Record{}} }
func (s *memState) key(a, b, c string) string { return a + "/" + b + "/" + c }
func (s *memState) PutRecord(_ context.Context, a, b, c string, r state.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[s.key(a, b, c)] = r
	return nil
}
func (s *memState) GetRecord(_ context.Context, a, b, c string) (state.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[s.key(a, b, c)]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return r, nil
}
func (s *memState) DeleteRecord(_ context.Context, a, b, c string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, s.key(a, b, c))
	return nil
}

// TestNotify_FanOut proves the MFAF delivers one datum to every consumer
// in a configuration ("collect once, deliver to many"): a config with
// two consumer URIs → POST /notify → both mock consumers receive the
// datum tagged with their correId.
func TestNotify_FanOut(t *testing.T) {
	// Two mock consumers.
	type hit struct {
		correId string
		val     int
	}
	hits := make(chan hit, 4)
	mk := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var env struct {
				CorreId string `json:"correId"`
				Data    struct {
					Load int `json:"load"`
				} `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&env)
			hits <- hit{env.CorreId, env.Data.Load}
			w.WriteHeader(http.StatusNoContent)
		}))
	}
	c1, c2 := mk(), mk()
	defer c1.Close()
	defer c2.Close()

	// Seed a configuration with the two consumers.
	st := newMemState()
	u1, u2 := c1.URL+"/notif", c2.URL+"/notif"
	cfg := server.Configuration{Config: gen.MfafConfiguration{MessageConfigurations: []gen.MessageConfiguration{
		{CorreId: "corr-A", NotificationURI: &u1},
		{CorreId: "corr-B", NotificationURI: &u2},
	}}}
	raw, _ := json.Marshal(cfg)
	_ = st.PutRecord(context.Background(), "mfaf", "configurations", "cfg-1", state.Record{Body: raw})

	srv := httptest.NewServer(server.Router(server.New(st, nil)))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/configurations/cfg-1/notify", "application/json",
		bytes.NewReader([]byte(`{"data":{"load":42}}`)))
	if err != nil {
		t.Fatalf("notify: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	var res struct{ Delivered, Total int }
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if res.Delivered != 2 || res.Total != 2 {
		t.Fatalf("fan-out summary = %+v, want delivered=2 total=2", res)
	}

	// Both consumers received the datum with the right correId.
	seen := map[string]int{}
	for i := 0; i < 2; i++ {
		h := <-hits
		seen[h.correId] = h.val
	}
	if seen["corr-A"] != 42 || seen["corr-B"] != 42 {
		t.Errorf("consumers did not both receive the datum: %v", seen)
	}
}

func TestNotify_UnknownConfig404(t *testing.T) {
	srv := httptest.NewServer(server.Router(server.New(newMemState(), nil)))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/configurations/nope/notify", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("notify: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", resp.StatusCode)
	}
}
