// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxComponentOverrides = 128
	maxComponentNameBytes = 64
)

var defaultController atomic.Pointer[Controller]

func DefaultController() *Controller { return defaultController.Load() }

// DebugHandler serves the authenticated default Controller surface.
func DebugHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := defaultController.Load()
		if controller == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "log control not enabled (use InitWithControl)",
			})
			return
		}
		controller.AdminHandler().ServeHTTP(w, r)
	})
}

// Controller owns dynamic log levels, authenticated administration, and the
// bounded redacted recent-record buffer. All methods are concurrency-safe.
type Controller struct {
	global     atomic.Int64
	minEnabled atomic.Int64
	revision   atomic.Uint64

	mutationMu        sync.Mutex
	mu                sync.RWMutex
	overrides         map[string]slog.Level
	overrideRevisions map[string]uint64

	buf *ringBuffer

	adminToken                string
	allowUnauthenticatedAdmin bool
}

func newController(global slog.Level, bufferCapacity int, adminToken string, allowUnauthenticatedAdmin bool) *Controller {
	controller := &Controller{
		overrides:                 map[string]slog.Level{},
		overrideRevisions:         map[string]uint64{},
		buf:                       newRingBuffer(bufferCapacity),
		adminToken:                adminToken,
		allowUnauthenticatedAdmin: allowUnauthenticatedAdmin,
	}
	controller.global.Store(int64(global))
	controller.minEnabled.Store(int64(global))
	return controller
}

func (c *Controller) SetLevel(name string) bool {
	return c.setLevel(name, 0)
}

// SetLevelFor changes the global level and restores the previous value after
// ttl. A later operator change cancels the pending restoration.
func (c *Controller) SetLevelFor(name string, ttl time.Duration) bool {
	if ttl <= 0 {
		return false
	}
	return c.setLevel(name, ttl)
}

func (c *Controller) setLevel(name string, ttl time.Duration) bool {
	level, ok := parseLevelStrict(name)
	if !ok {
		return false
	}
	c.mutationMu.Lock()
	previous := c.Level()
	generation := c.revision.Add(1)
	c.global.Store(int64(level))
	c.recomputeMin()
	if ttl > 0 {
		time.AfterFunc(ttl, func() {
			c.mutationMu.Lock()
			defer c.mutationMu.Unlock()
			if c.revision.Load() != generation {
				return
			}
			c.revision.Add(1)
			c.global.Store(int64(previous))
			c.recomputeMin()
			slog.Info("logging level override expired",
				"event", "log.admin.override_expired",
				"scope", "global",
				"restored_level", strings.ToLower(previous.String()))
		})
	}
	c.mutationMu.Unlock()
	return true
}

func (c *Controller) Level() slog.Level { return slog.Level(c.global.Load()) }

func (c *Controller) SetComponentLevel(component, name string) bool {
	return c.setComponentLevel(component, name, 0)
}

// SetComponentLevelFor applies an expiring per-component level override.
func (c *Controller) SetComponentLevelFor(component, name string, ttl time.Duration) bool {
	if ttl <= 0 {
		return false
	}
	return c.setComponentLevel(component, name, ttl)
}

func (c *Controller) setComponentLevel(component, name string, ttl time.Duration) bool {
	component = strings.TrimSpace(component)
	if !validComponentName(component) {
		return false
	}
	level, ok := parseLevelStrict(name)
	if !ok {
		return false
	}

	c.mutationMu.Lock()
	c.mu.Lock()
	previous, existed := c.overrides[component]
	if !existed && len(c.overrides) >= maxComponentOverrides {
		c.mu.Unlock()
		c.mutationMu.Unlock()
		return false
	}
	generation := c.revision.Add(1)
	c.overrides[component] = level
	c.overrideRevisions[component] = generation
	c.mu.Unlock()
	c.recomputeMin()

	if ttl > 0 {
		time.AfterFunc(ttl, func() {
			c.mutationMu.Lock()
			defer c.mutationMu.Unlock()
			c.mu.Lock()
			if c.overrideRevisions[component] != generation {
				c.mu.Unlock()
				return
			}
			if existed {
				c.overrides[component] = previous
				c.overrideRevisions[component] = c.revision.Add(1)
			} else {
				delete(c.overrides, component)
				delete(c.overrideRevisions, component)
			}
			c.mu.Unlock()
			c.recomputeMin()
			slog.Info("logging component override expired",
				"event", "log.admin.override_expired",
				"scope", "component",
				"component_target", component)
		})
	}
	c.mutationMu.Unlock()
	return true
}

func (c *Controller) ClearComponentLevel(component string) {
	component = strings.TrimSpace(component)
	if !validComponentName(component) {
		return
	}
	c.mutationMu.Lock()
	c.mu.Lock()
	delete(c.overrides, component)
	delete(c.overrideRevisions, component)
	c.revision.Add(1)
	c.mu.Unlock()
	c.recomputeMin()
	c.mutationMu.Unlock()
}

func validComponentName(component string) bool {
	if component == "" || len(component) > maxComponentNameBytes {
		return false
	}
	for _, char := range component {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func (c *Controller) ComponentLevels() map[string]string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]string, len(c.overrides))
	for component, level := range c.overrides {
		out[component] = strings.ToLower(level.String())
	}
	return out
}

func (c *Controller) effectiveLevel(component string) slog.Level {
	if component != "" {
		c.mu.RLock()
		level, ok := c.overrides[component]
		c.mu.RUnlock()
		if ok {
			return level
		}
	}
	return slog.Level(c.global.Load())
}

func (c *Controller) recomputeMin() {
	minimum := slog.Level(c.global.Load())
	c.mu.RLock()
	for _, level := range c.overrides {
		if level < minimum {
			minimum = level
		}
	}
	c.mu.RUnlock()
	c.minEnabled.Store(int64(minimum))
}

func (c *Controller) Recent(filter RecentFilter) []Entry { return c.buf.recent(filter) }
func (c *Controller) ClearBuffer()                       { c.buf.clear() }
func (c *Controller) BufferStats() (size, capacity int, dropped, lastSeq int64) {
	return c.buf.stats()
}

type levelHandler struct {
	inner     slog.Handler
	ctrl      *Controller
	component string
}

func newLevelHandler(inner slog.Handler, controller *Controller) *levelHandler {
	return &levelHandler{inner: inner, ctrl: controller}
}

func (h *levelHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.Level(h.ctrl.minEnabled.Load())
}

func (h *levelHandler) Handle(ctx context.Context, record slog.Record) error {
	if record.Level < h.ctrl.effectiveLevel(h.component) {
		return nil
	}
	return h.inner.Handle(ctx, record)
}

func (h *levelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	component := h.component
	for _, attr := range attrs {
		if attr.Key == "component" {
			component = attr.Value.String()
		}
	}
	return &levelHandler{inner: h.inner.WithAttrs(attrs), ctrl: h.ctrl, component: component}
}

func (h *levelHandler) WithGroup(name string) slog.Handler {
	return &levelHandler{inner: h.inner.WithGroup(name), ctrl: h.ctrl, component: h.component}
}

func parseLevelStrict(value string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error", "err":
		return slog.LevelError, true
	default:
		return 0, false
	}
}

func levelValue(value string) slog.Level {
	level, _ := parseLevelStrict(value)
	return level
}
