// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	maxAdminBodyBytes = 4096
	maxRecentLimit    = 1000
	defaultDebugTTL   = 15 * time.Minute
	maxOverrideTTL    = time.Hour
)

type levelRequest struct {
	Level string `json:"level"`
	TTL   string `json:"ttl,omitempty"`
}

// AdminHandler exposes authenticated, bounded runtime log management.
// Production configuration must provide LOG_ADMIN_TOKEN or
// LOG_ADMIN_TOKEN_FILE. LOG_ADMIN_INSECURE is an explicit development-only
// escape hatch and is rejected by strict mode.
func (c *Controller) AdminHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/level", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{
				"level":      strings.ToLower(c.Level().String()),
				"components": c.ComponentLevels(),
			})
		case http.MethodPut:
			var body levelRequest
			if err := decodeAdminJSON(w, r, &body); err != nil {
				return
			}
			ttl, err := adminTTL(body.Level, body.TTL)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			previous := c.Level()
			var applied bool
			if ttl > 0 {
				applied = c.SetLevelFor(body.Level, ttl)
			} else {
				applied = c.SetLevel(body.Level)
			}
			if !applied {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown level " + body.Level})
				return
			}
			auditAdmin(r, "log.admin.global_level_changed",
				"previous_level", strings.ToLower(previous.String()),
				"level", strings.ToLower(c.Level().String()),
				"ttl", ttl.String())
			writeJSON(w, http.StatusOK, map[string]any{
				"level": strings.ToLower(c.Level().String()),
				"ttl":   ttl.String(),
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/level/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		component := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/level/"))
		if !validComponentName(component) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid component name"})
			return
		}
		var body levelRequest
		if err := decodeAdminJSON(w, r, &body); err != nil {
			return
		}
		if strings.TrimSpace(body.Level) == "" {
			c.ClearComponentLevel(component)
			auditAdmin(r, "log.admin.component_level_cleared", "component_target", component)
			writeJSON(w, http.StatusOK, map[string]string{"component": component, "level": "cleared"})
			return
		}
		ttl, err := adminTTL(body.Level, body.TTL)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		var applied bool
		if ttl > 0 {
			applied = c.SetComponentLevelFor(component, body.Level, ttl)
		} else {
			applied = c.SetComponentLevel(component, body.Level)
		}
		if !applied {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid level or component override capacity reached",
			})
			return
		}
		auditAdmin(r, "log.admin.component_level_changed",
			"component_target", component,
			"level", strings.ToLower(body.Level),
			"ttl", ttl.String())
		writeJSON(w, http.StatusOK, map[string]any{
			"component": component,
			"level":     strings.ToLower(body.Level),
			"ttl":       ttl.String(),
		})
	})

	mux.HandleFunc("/logs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		query := r.URL.Query()
		filter := RecentFilter{Component: query.Get("component"), TraceID: query.Get("trace"), Limit: 500}
		if filter.Component != "" && !validComponentName(filter.Component) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid component filter"})
			return
		}
		if after := query.Get("after"); after != "" {
			value, err := strconv.ParseInt(after, 10, 64)
			if err != nil || value < 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "after must be a non-negative integer"})
				return
			}
			filter.AfterSeq = value
		}
		if level := query.Get("level"); level != "" {
			value, ok := parseLevelStrict(level)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid level filter"})
				return
			}
			filter.MinLevel = value
		}
		if limit := query.Get("limit"); limit != "" {
			value, err := strconv.Atoi(limit)
			if err != nil || value <= 0 || value > maxRecentLimit {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be between 1 and 1000"})
				return
			}
			filter.Limit = value
		}
		entries := c.Recent(filter)
		size, capacity, dropped, lastSeq := c.BufferStats()
		writeJSON(w, http.StatusOK, map[string]any{
			"entries": entries,
			"buffer": map[string]any{
				"size": size, "capacity": capacity, "dropped": dropped, "lastSeq": lastSeq,
			},
		})
	})

	mux.HandleFunc("/logs/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		c.ClearBuffer()
		auditAdmin(r, "log.admin.buffer_cleared")
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		size, capacity, dropped, lastSeq := c.BufferStats()
		writeJSON(w, http.StatusOK, map[string]any{
			"level":      strings.ToLower(c.Level().String()),
			"components": c.ComponentLevels(),
			"buffer": map[string]any{
				"size": size, "capacity": capacity, "dropped": dropped, "lastSeq": lastSeq,
			},
		})
	})

	return c.authenticateAdmin(mux)
}

func (c *Controller) authenticateAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.allowUnauthenticatedAdmin {
			next.ServeHTTP(w, r)
			return
		}
		if c.adminToken == "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "log administration is disabled: configure LOG_ADMIN_TOKEN_FILE",
			})
			return
		}
		scheme, supplied, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || !secureTokenEqual(c.adminToken, strings.TrimSpace(supplied)) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mmt-log-admin"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func secureTokenEqual(expected, supplied string) bool {
	expectedHash := sha256.Sum256([]byte(expected))
	suppliedHash := sha256.Sum256([]byte(supplied))
	return subtle.ConstantTimeCompare(expectedHash[:], suppliedHash[:]) == 1
}

func decodeAdminJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad body: " + err.Error()})
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("multiple JSON values")
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad body: " + err.Error()})
		return err
	}
	return nil
}

func adminTTL(level, raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if parsed, ok := parseLevelStrict(level); ok && parsed == slog.LevelDebug {
			return defaultDebugTTL, nil
		}
		return 0, nil
	}
	ttl, err := time.ParseDuration(raw)
	if err != nil || ttl <= 0 || ttl > maxOverrideTTL {
		return 0, fmt.Errorf("ttl must be > 0 and <= %s", maxOverrideTTL)
	}
	return ttl, nil
}

func auditAdmin(r *http.Request, event string, attrs ...any) {
	actor := strings.TrimSpace(r.Header.Get("X-Operator-Id"))
	if actor == "" {
		actor = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
	}
	if actor == "" {
		actor, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	fields := []any{"event", event, "actor", actor}
	fields = append(fields, attrs...)
	slog.Info("logging administration changed", fields...)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
