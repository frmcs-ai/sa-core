// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package client wraps the SMF's outbound SBI surfaces: the PCF
// (Npcf_SMPolicyControl, TS 29.512) and the AMF
// (Namf_Communication N1N2MessageTransfer, TS 29.518).
package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// ErrNotStarted is returned by operations before Start.
var ErrNotStarted = errors.New("client/pcf: not started")

// PCFConfig holds the PCF client's HTTP tunables.
type PCFConfig struct {
	Endpoint        string
	RequestTimeout  time.Duration
	DialTimeout     time.Duration
	IdleConnTimeout time.Duration
	Logger          *slog.Logger // optional; defaults to slog.Default()

	// NFPool selects a PCF INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil sends every request to Endpoint, which under h2c
	// means one connection to one producer pod for this process's
	// lifetime -- the concentration measured at 8 SMF replicas reached
	// by 3, and a 3-replica UDR fleet at 99.7% on one pod.
	NFPool *nfpool.Pool
}

// Validate the config.
func (c PCFConfig) Validate() error {
	if c.Endpoint == "" && c.NFPool == nil {
		return errors.New("client/pcf: Endpoint or NFPool required")
	}
	if c.Endpoint != "" && !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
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

// PCF is the platform-shaped Npcf_SMPolicyControl client.
type PCF struct {
	cfg    PCFConfig
	logger *slog.Logger

	mu      sync.RWMutex
	httpCli *http.Client
	// sbi owns the pooled+instrumented transport (platform/observability/
	// saturation.NewSBITransport); Pool() exposes its saturation source.
	sbi   *saturation.SBITransport
	inner *gen.ClientWithResponses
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

// Start dials the PCF via a HEAD probe with bounded retry.
func (p *PCF) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.inner != nil {
		p.mu.Unlock()
		return errors.New("client/pcf: Start called twice")
	}
	// Pooled + instrumented: Go's default transport keeps 2 idle conns
	// per host and SBI is plaintext, so under load every request past
	// those dialled fresh — the AMF→UDSF outage class, found again here
	// when PDU establishment plateaued with the SMF idle (10k-cp rung).
	p.sbi = saturation.NewSBITransport("smf-npcf", saturation.SBITransportConfig{
		DialTimeout: p.cfg.DialTimeout, IdleConnTimeout: p.cfg.IdleConnTimeout,
	})
	httpCli := &http.Client{Timeout: p.cfg.RequestTimeout, Transport: nfpool.Balance(p.cfg.NFPool, p.sbi.RoundTripper)}
	_, base, err := nfpool.ResolveBaseURL(ctx, p.cfg.NFPool, p.cfg.Endpoint)
	if err != nil {
		p.sbi.CloseIdleConnections()
		p.sbi = nil
		p.mu.Unlock()
		return fmt.Errorf("client/pcf: resolve producer: %w", err)
	}
	server := base + "/npcf-smpolicycontrol/v1"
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
	// The saturation wrapper is not an *http.Transport — close via the
	// retained real one, or idle conns silently outlive Stop.
	if p.sbi != nil {
		p.sbi.CloseIdleConnections()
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
	ctx, base, err := nfpool.ResolveBaseURL(ctx, p.cfg.NFPool, p.cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("client/pcf: resolve producer: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, base, nil)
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

// CreateSMPolicy establishes the SM Policy Association
// (TS 29.512 §4.2.2.2). Returns the smPolicyId parsed from the
// Location header plus the decision.
func (p *PCF) CreateSMPolicy(ctx context.Context, ctxData gen.SmPolicyContextData) (string, *gen.SmPolicyDecision, error) {
	p.mu.RLock()
	inner := p.inner
	p.mu.RUnlock()
	if inner == nil {
		return "", nil, ErrNotStarted
	}
	resp, err := inner.CreateSMPolicyWithResponse(ctx, ctxData)
	if err != nil {
		return "", nil, fmt.Errorf("client/pcf: POST sm-policies: %w", err)
	}
	if resp.HTTPResponse.StatusCode != http.StatusCreated {
		return "", nil, fmt.Errorf("client/pcf: POST sm-policies: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
	if resp.JSON201 == nil {
		return "", nil, fmt.Errorf("client/pcf: empty 201 body")
	}
	loc := resp.HTTPResponse.Header.Get("Location")
	if loc == "" {
		return "", nil, fmt.Errorf("client/pcf: 201 without Location header")
	}
	id := loc[strings.LastIndex(loc, "/")+1:]
	return id, resp.JSON201, nil
}

// UpdateSMPolicy reports SMF-side policy-control events to the PCF
// (TS 29.512 §4.2.4, Npcf_SMPolicyControl_Update): POST
// {smPolicyUri}/update with an SmPolicyUpdateContextData. The SMF uses
// it here to report PCC-rule enforcement outcomes ("ruleReports",
// §4.2.4.7 / §4.2.4.16) — a QoS flow the gNB admitted (ruleStatus
// ACTIVE) or refused (INACTIVE + failureCode RES_ALLO_FAIL). The
// updated SmPolicyDecision the PCF returns (200) is discarded here: the
// PCF also re-derives it and the SMF already applied the flow change;
// this call is a best-effort report, not a decision fetch. 404 (the
// association is gone) is treated as success — nothing left to report.
func (p *PCF) UpdateSMPolicy(ctx context.Context, smPolicyID string, upd gen.SmPolicyUpdateContextData) error {
	p.mu.RLock()
	inner := p.inner
	p.mu.RUnlock()
	if inner == nil {
		return ErrNotStarted
	}
	resp, err := inner.UpdateSMPolicyWithResponse(ctx, smPolicyID, upd)
	if err != nil {
		return fmt.Errorf("client/pcf: POST update: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return nil
	default:
		return fmt.Errorf("client/pcf: POST update: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
}

// DeleteSMPolicy terminates the association (TS 29.512 §4.2.5).
func (p *PCF) DeleteSMPolicy(ctx context.Context, smPolicyID string) error {
	p.mu.RLock()
	inner := p.inner
	p.mu.RUnlock()
	if inner == nil {
		return ErrNotStarted
	}
	resp, err := inner.DeleteSMPolicyWithResponse(ctx, smPolicyID, gen.SmPolicyDeleteData{})
	if err != nil {
		return fmt.Errorf("client/pcf: POST delete: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusNoContent, http.StatusNotFound:
		// 404 = already gone; deletion is idempotent from the SMF side.
		return nil
	default:
		return fmt.Errorf("client/pcf: POST delete: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
}

// Pool returns the client's connection-pool saturation source, or nil
// before Start. The SMF registers it so a binding label can name this
// SBI path.
func (p *PCF) Pool() *saturation.PoolSource {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.sbi == nil {
		return nil
	}
	return p.sbi.Pool
}
