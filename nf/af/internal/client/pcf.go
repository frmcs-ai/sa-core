// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package client wraps the AF's outbound SBI surface: the PCF
// (Npcf_PolicyAuthorization, TS 29.514).
package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// ErrNotStarted is returned by operations before Start.
var ErrNotStarted = errors.New("client/pcf: not started")

// ErrNotFound is returned when the PCF reports the app-session is gone.
var ErrNotFound = errors.New("client/pcf: app-session not found")

// PCFConfig holds the PCF client's HTTP tunables.
type PCFConfig struct {
	Endpoint        string
	RequestTimeout  time.Duration
	DialTimeout     time.Duration
	IdleConnTimeout time.Duration
	Logger          *slog.Logger // optional; defaults to slog.Default()
}

// Validate the config.
func (c PCFConfig) Validate() error {
	if c.Endpoint == "" {
		return errors.New("client/pcf: Endpoint required")
	}
	if !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return fmt.Errorf("client/pcf: Endpoint must start with http(s):// (got %q)", c.Endpoint)
	}
	if c.RequestTimeout <= 0 {
		return errors.New("client/pcf: RequestTimeout must be > 0")
	}
	if c.DialTimeout <= 0 {
		return errors.New("client/pcf: DialTimeout must be > 0")
	}
	return nil
}

// PCF is the platform-shaped Npcf_PolicyAuthorization client.
type PCF struct {
	cfg    PCFConfig
	logger *slog.Logger

	mu      sync.RWMutex
	httpCli *http.Client
	inner   *gen.ClientWithResponses
}

// NewPCF constructs an unconnected client.
func NewPCF(cfg PCFConfig) (*PCF, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &PCF{cfg: cfg, logger: logger}, nil
}

// Name implements lifecycle.Component.
func (p *PCF) Name() string { return "pcf-client" }

// Start dials the PCF with bounded retry.
func (p *PCF) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.inner != nil {
		p.mu.Unlock()
		return errors.New("client/pcf: Start called twice")
	}
	httpCli := &http.Client{
		Timeout: p.cfg.RequestTimeout,
		Transport: &http.Transport{
			DialContext:       (&net.Dialer{Timeout: p.cfg.DialTimeout}).DialContext,
			IdleConnTimeout:   p.cfg.IdleConnTimeout,
			ForceAttemptHTTP2: true,
		},
	}
	server := strings.TrimRight(p.cfg.Endpoint, "/") + "/npcf-policyauthorization/v1"
	inner, err := gen.NewClientWithResponses(server, gen.WithHTTPClient(httpCli))
	if err != nil {
		p.mu.Unlock()
		return fmt.Errorf("client/pcf: build gen client: %w", err)
	}
	p.httpCli = httpCli
	p.inner = inner
	p.mu.Unlock()
	return startup.RetryStart(ctx, "pcf-client", p.Check,
		config.OperatorDuration("SBI_CLIENT_START_RETRY_INTERVAL"),
		config.OperatorDuration("SBI_CLIENT_START_RETRY_TIMEOUT"), p.logger)
}

// Stop closes idle conns.
func (p *PCF) Stop(_ context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.httpCli == nil {
		return nil
	}
	if tr, ok := p.httpCli.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	p.httpCli = nil
	p.inner = nil
	return nil
}

// Check probes the PCF. Any HTTP response = healthy.
func (p *PCF) Check(ctx context.Context) error {
	p.mu.RLock()
	httpCli := p.httpCli
	p.mu.RUnlock()
	if httpCli == nil {
		return ErrNotStarted
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, p.cfg.Endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("client/pcf: probe: %w", err)
	}
	_ = resp.Body.Close()
	return nil
}

// CreateAppSession posts an Individual Application Session Context
// (TS 29.514 §4.2.2). Returns the appSessionId parsed from Location.
func (p *PCF) CreateAppSession(ctx context.Context, asc gen.AppSessionContext) (string, error) {
	p.mu.RLock()
	inner := p.inner
	p.mu.RUnlock()
	if inner == nil {
		return "", ErrNotStarted
	}
	resp, err := inner.PostAppSessionsWithResponse(ctx, asc)
	if err != nil {
		return "", fmt.Errorf("client/pcf: POST app-sessions: %w", err)
	}
	if resp.HTTPResponse.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("client/pcf: POST app-sessions: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
	loc := resp.HTTPResponse.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("client/pcf: 201 without Location header")
	}
	return loc[strings.LastIndex(loc, "/")+1:], nil
}

// UpdateAppSession modifies an app-session's service info via PATCH
// (TS 29.514 §4.2.3). Returns the updated AppSessionContext.
func (p *PCF) UpdateAppSession(ctx context.Context, appSessionID string, upd gen.AppSessionContextUpdateData) (*gen.AppSessionContext, error) {
	p.mu.RLock()
	inner := p.inner
	p.mu.RUnlock()
	if inner == nil {
		return nil, ErrNotStarted
	}
	resp, err := inner.ModAppSessionWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, appSessionID, upd)
	if err != nil {
		return nil, fmt.Errorf("client/pcf: PATCH app-session: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK:
		return resp.JSON200, nil
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("client/pcf: PATCH app-session: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
}

// DeleteAppSession terminates the app-session (TS 29.514 §4.2.4).
// Treats 404 as success — deletion is idempotent from the AF side.
func (p *PCF) DeleteAppSession(ctx context.Context, appSessionID string) error {
	p.mu.RLock()
	inner := p.inner
	p.mu.RUnlock()
	if inner == nil {
		return ErrNotStarted
	}
	resp, err := inner.DeleteAppSessionWithResponse(ctx, appSessionID)
	if err != nil {
		return fmt.Errorf("client/pcf: POST app-session delete: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusNoContent, http.StatusNotFound:
		return nil
	default:
		return fmt.Errorf("client/pcf: POST app-session delete: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
}
