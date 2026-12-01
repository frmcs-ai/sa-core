// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n3iwf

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

// httpComponent is the N3IWF's liveness/readiness + metrics HTTP
// surface. The N3IWF itself speaks IKEv2/ESP/GTP-U on UDP (see
// transport.go); this TCP listener exists only so the pod exposes the
// same probe/metrics contract as every other NF.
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
		return nil, errors.New("n3iwf: httpComponent name is empty")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("n3iwf: bind %s on %q: %w", name, addr, err)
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
		return fmt.Errorf("n3iwf: %s Start called twice", h.name)
	}
	h.started = true
	go func() {
		if err := h.server.Serve(h.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			h.logger.Error("n3iwf: http server exited", "component", h.name, "err", err)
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
		return fmt.Errorf("n3iwf: %s shutdown: %w", h.name, err)
	}
	return nil
}
