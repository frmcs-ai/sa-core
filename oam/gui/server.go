// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package gui is a local OAM console for the MMT Studio Core: a Bootstrap
// single-page app with a left pane of NF "blocks" and a right pane whose
// horizontal tabs show each block's Overview / Config (CM) / FM (alarms) /
// KPI (PM) / Interfaces.
//
// It is the local, self-contained counterpart to the OSS/BSS management
// plane (TS 28.5xx): the OSS drives PM/FM/CM at scale; this console reads
// the same shapes (FM alarms, KPI counters) and writes config (CM) against
// an in-memory model so an operator has a working single-node view without
// a full OSS. Wire the model to live NF /healthz + Prometheus /metrics to
// make the numbers real.
//
// Static assets (Bootstrap 5 + Icons, vendored) and the SPA are embedded,
// so `oam-gui` is a single self-contained binary.
package gui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

//go:embed static
var staticFS embed.FS

// Server holds the (mutable) block model behind a mutex — config writes and
// alarm clears mutate it in place. When a Poller is attached, live scrapes
// of each NF's /readyz + /metrics fold status/KPIs/alarms into the model.
type Server struct {
	mu     sync.RWMutex
	blocks []Block
	index  map[string]int
	poller *Poller
}

// SetPoller attaches a live poller (enables POST /api/refresh).
func (s *Server) SetPoller(p *Poller) { s.poller = p }

// applyLive folds one NF's scrape result into its block.
func (s *Server) applyLive(id, status string, live *LiveInfo, kpis []KPI, alarms []Alarm) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.index[id]
	if !ok {
		return
	}
	b := &s.blocks[i]
	b.Status = status
	b.Live = live
	if len(kpis) > 0 { // keep sample KPIs if /metrics was unreachable
		b.KPIs = kpis
	}
	b.Alarms = alarms // live status supersedes the seeded alarms
}

// New builds a Server seeded from Catalog().
func New() *Server {
	blocks := Catalog()
	idx := make(map[string]int, len(blocks))
	for i := range blocks {
		normalize(&blocks[i]) // nil slices → [] so the JSON is JS-safe
		idx[blocks[i].ID] = i
	}
	return &Server{blocks: blocks, index: idx}
}

// normalize ensures every slice field marshals as [] not null (a nil Go
// slice serialises to JSON null, which breaks .filter/.map in the SPA).
func normalize(b *Block) {
	if b.Specs == nil {
		b.Specs = []string{}
	}
	if b.Interfaces == nil {
		b.Interfaces = []Iface{}
	}
	if b.Config == nil {
		b.Config = []KV{}
	}
	if b.Alarms == nil {
		b.Alarms = []Alarm{}
	}
	if b.KPIs == nil {
		b.KPIs = []KPI{}
	}
}

// Router mounts the SPA + JSON API.
func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)

	sub, _ := fs.Sub(staticFS, "static")
	fileServer := http.FileServer(http.FS(sub))
	r.Handle("/static/*", http.StripPrefix("/static/", fileServer))
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, sub, "index.html")
	})
	r.Get("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	r.Route("/api", func(r chi.Router) {
		r.Get("/model", s.getModel)
		r.Get("/summary", s.getSummary)
		r.Get("/nfs/{id}", s.getBlock)
		r.Put("/nfs/{id}/config", s.putConfig)
		r.Post("/nfs/{id}/alarms/{alarmID}/clear", s.clearAlarm)
		r.Post("/refresh", s.refresh)
	})
	return r
}

// refresh triggers an immediate live scrape (no-op if no poller attached).
func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	if s.poller == nil {
		writeJSON(w, http.StatusOK, map[string]any{"live": false})
		return
	}
	s.poller.PollOnce(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"live": true})
}

func (s *Server) getModel(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"groups": GroupOrder,
		"blocks": s.blocks,
		"live":   s.poller != nil,
	})
}

// getSummary powers the navbar counters.
func (s *Server) getSummary(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sev := map[string]int{"critical": 0, "major": 0, "minor": 0, "warning": 0}
	up, degraded, down := 0, 0, 0
	for _, b := range s.blocks {
		switch b.Status {
		case "up":
			up++
		case "degraded":
			degraded++
		case "down":
			down++
		}
		for _, a := range b.Alarms {
			if !a.Cleared {
				sev[a.Severity]++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nfCount": len(s.blocks), "up": up, "degraded": degraded, "down": down,
		"alarms": sev,
	})
}

func (s *Server) getBlock(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i, ok := s.index[chi.URLParam(r, "id")]; ok {
		writeJSON(w, http.StatusOK, s.blocks[i])
		return
	}
	http.Error(w, "unknown block", http.StatusNotFound)
}

// putConfig writes one editable config item (CM). Body: {"key","value"}.
func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	var in struct{ Key, Value string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.index[chi.URLParam(r, "id")]
	if !ok {
		http.Error(w, "unknown block", http.StatusNotFound)
		return
	}
	for j := range s.blocks[i].Config {
		if s.blocks[i].Config[j].Key == in.Key {
			if !s.blocks[i].Config[j].Editable {
				http.Error(w, "read-only key", http.StatusForbidden)
				return
			}
			s.blocks[i].Config[j].Value = in.Value
			writeJSON(w, http.StatusOK, s.blocks[i].Config[j])
			return
		}
	}
	http.Error(w, "unknown key", http.StatusNotFound)
}

// clearAlarm marks an FM alarm cleared.
func (s *Server) clearAlarm(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.index[chi.URLParam(r, "id")]
	if !ok {
		http.Error(w, "unknown block", http.StatusNotFound)
		return
	}
	aid := chi.URLParam(r, "alarmID")
	for j := range s.blocks[i].Alarms {
		if s.blocks[i].Alarms[j].ID == aid {
			s.blocks[i].Alarms[j].Cleared = true
			// a block with no active alarms recovers to "up" (unless down).
			if s.blocks[i].Status == "degraded" && activeAlarms(s.blocks[i]) == 0 {
				s.blocks[i].Status = "up"
			}
			writeJSON(w, http.StatusOK, s.blocks[i].Alarms[j])
			return
		}
	}
	http.Error(w, "unknown alarm", http.StatusNotFound)
}

func activeAlarms(b Block) int {
	n := 0
	for _, a := range b.Alarms {
		if !a.Cleared {
			n++
		}
	}
	return n
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
