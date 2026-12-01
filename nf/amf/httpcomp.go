// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"

	"github.com/makemytechnology/mmt-studio-core/platform/config"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
)

// httpComponent wraps an *http.Server in the lifecycle.Component
// contract. The listener is bound eagerly in New so the actual port
// is knowable (":0" ephemeral → resolved address) before Start runs.
type httpComponent struct {
	name     string
	server   *http.Server
	listener net.Listener
	logger   *slog.Logger

	mu      sync.Mutex
	started bool
	stopped bool
}

func newHTTPComponent(name, addr string, handler http.Handler, logger *slog.Logger) (*httpComponent, error) {
	if name == "" {
		return nil, errors.New("amf: httpComponent name is empty")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("amf: bind %s on %q: %w", name, addr, err)
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &httpComponent{
		name:     name,
		listener: ln,
		logger:   logger,
		server: &http.Server{
			Handler:           sbihttp.H2C(handler),
			ReadHeaderTimeout: config.OperatorDuration("HTTP_READ_HEADER_TIMEOUT"),
		},
	}, nil
}

func (h *httpComponent) Name() string { return h.name }
func (h *httpComponent) Addr() string { return h.listener.Addr().String() }

func (h *httpComponent) Start(_ context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.started {
		return fmt.Errorf("amf: %s Start called twice", h.name)
	}
	h.started = true
	go func() {
		if err := h.server.Serve(h.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			h.logger.Error("amf: http server exited", "component", h.name, "err", err)
		}
	}()
	return nil
}

func (h *httpComponent) Stop(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.started || h.stopped {
		return nil
	}
	h.stopped = true
	if err := h.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("amf: %s shutdown: %w", h.name, err)
	}
	return nil
}
