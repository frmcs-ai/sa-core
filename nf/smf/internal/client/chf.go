// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file adds the SMF's outbound Nchf_ConvergedCharging surface
// (TS 32.291) — the SMF is the charging trigger for the PDU session.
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

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nchf_convergedcharging"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// CHFConfig holds the CHF client's HTTP tunables.
type CHFConfig struct {
	Endpoint        string
	RequestTimeout  time.Duration
	DialTimeout     time.Duration
	IdleConnTimeout time.Duration
	// RatingGroup is the rating group the SMF reports usage against.
	RatingGroup int
	// RequestedUnitVolume is the TotalVolume requested in the initial
	// MultipleUnitUsage. It is operator policy, not a TS 32.291 constant.
	RequestedUnitVolume int64
	Logger              *slog.Logger

	// NFPool selects a CHF INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil sends every request to Endpoint, which under h2c
	// means one connection to one producer pod for this process's
	// lifetime -- the concentration measured at 8 SMF replicas reached
	// by 3, and a 3-replica UDR fleet at 99.7% on one pod.
	NFPool *nfpool.Pool
}

// Validate the config.
func (c CHFConfig) Validate() error {
	if c.Endpoint == "" && c.NFPool == nil {
		return errors.New("client/chf: Endpoint or NFPool required")
	}
	if c.Endpoint != "" && !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return fmt.Errorf("client/chf: Endpoint must start with http(s):// (got %q)", c.Endpoint)
	}
	if c.RequestTimeout <= 0 {
		return errors.New("client/chf: RequestTimeout must be > 0")
	}
	if c.DialTimeout <= 0 {
		return errors.New("client/chf: DialTimeout must be > 0")
	}
	if c.RatingGroup <= 0 {
		return errors.New("client/chf: RatingGroup must be > 0")
	}
	if c.RequestedUnitVolume <= 0 {
		return errors.New("client/chf: RequestedUnitVolume must be > 0")
	}
	return nil
}

// CHF is the platform-shaped Nchf_ConvergedCharging client.
type CHF struct {
	cfg    CHFConfig
	logger *slog.Logger

	mu      sync.RWMutex
	httpCli *http.Client
	// sbi owns the pooled+instrumented transport (platform/observability/
	// saturation.NewSBITransport); Pool() exposes its saturation source.
	sbi   *saturation.SBITransport
	inner *gen.ClientWithResponses
	seq   int
}

// NewCHF constructs an unconnected client.
func NewCHF(cfg CHFConfig) (*CHF, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &CHF{cfg: cfg, logger: logger}, nil
}

// Name implements lifecycle.Component.
func (c *CHF) Name() string { return "chf-client" }

// Start dials the CHF with bounded retry.
func (c *CHF) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.inner != nil {
		c.mu.Unlock()
		return errors.New("client/chf: Start called twice")
	}
	// Pooled + instrumented: Go's default transport keeps 2 idle conns
	// per host and SBI is plaintext, so under load every request past
	// those dialled fresh — the AMF→UDSF outage class, found again here
	// when PDU establishment plateaued with the SMF idle (10k-cp rung).
	c.sbi = saturation.NewSBITransport("smf-nchf", saturation.SBITransportConfig{
		DialTimeout: c.cfg.DialTimeout, IdleConnTimeout: c.cfg.IdleConnTimeout,
	})
	httpCli := &http.Client{Timeout: c.cfg.RequestTimeout, Transport: nfpool.Balance(c.cfg.NFPool, c.sbi.RoundTripper)}
	_, base, err := nfpool.ResolveBaseURL(ctx, c.cfg.NFPool, c.cfg.Endpoint)
	if err != nil {
		c.sbi.CloseIdleConnections()
		c.sbi = nil
		c.mu.Unlock()
		return fmt.Errorf("client/chf: resolve producer: %w", err)
	}
	server := base + "/nchf-convergedcharging/v3"
	inner, err := gen.NewClientWithResponses(server, gen.WithHTTPClient(httpCli))
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("client/chf: build gen client: %w", err)
	}
	c.httpCli = httpCli
	c.inner = inner
	c.mu.Unlock()
	return startup.RetryStart(ctx, "chf-client", c.Check,
		config.OperatorDuration("SBI_CLIENT_START_RETRY_INTERVAL"),
		config.OperatorDuration("SBI_CLIENT_START_RETRY_TIMEOUT"), c.logger)
}

// Stop closes idle conns.
func (c *CHF) Stop(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpCli == nil {
		return nil
	}
	// The saturation wrapper is not an *http.Transport — close via the
	// retained real one, or idle conns silently outlive Stop.
	if c.sbi != nil {
		c.sbi.CloseIdleConnections()
	}
	c.httpCli = nil
	c.inner = nil
	return nil
}

// Check probes the CHF. Any HTTP response = healthy.
func (c *CHF) Check(ctx context.Context) error {
	c.mu.RLock()
	httpCli := c.httpCli
	c.mu.RUnlock()
	if httpCli == nil {
		return ErrNotStarted
	}
	ctx, base, err := nfpool.ResolveBaseURL(ctx, c.cfg.NFPool, c.cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("client/chf: resolve producer: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, base, nil)
	if err != nil {
		return err
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("client/chf: probe: %w", err)
	}
	_ = resp.Body.Close()
	return nil
}

// CreateCharging opens a charging session for the PDU session
// (TS 32.291 §5.2.2.2). Returns the chargingDataRef from the Location
// header.
func (c *CHF) CreateCharging(ctx context.Context, supi string, pduSessionID int) (string, error) {
	c.mu.Lock()
	inner := c.inner
	c.seq++
	seq := c.seq
	c.mu.Unlock()
	if inner == nil {
		return "", ErrNotStarted
	}
	reqUnit := c.cfg.RequestedUnitVolume
	body := gen.CreateChargingDataJSONRequestBody{
		InvocationSequenceNumber: seq,
		InvocationTimeStamp:      time.Now().UTC(),
		SubscriberIdentifier:     &supi,
		NfConsumerIdentification: gen.NFIdentification{NodeFunctionality: gen.NodeFunctionality("SMF")},
		MultipleUnitUsage: &[]gen.MultipleUnitUsage{{
			RatingGroup:   c.cfg.RatingGroup,
			RequestedUnit: &gen.RequestedUnit{TotalVolume: &reqUnit},
		}},
	}
	resp, err := inner.CreateChargingDataWithResponse(ctx, body)
	if err != nil {
		return "", fmt.Errorf("client/chf: POST chargingdata: %w", err)
	}
	if resp.HTTPResponse.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("client/chf: POST chargingdata: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
	loc := resp.HTTPResponse.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("client/chf: 201 without Location header")
	}
	return loc[strings.LastIndex(loc, "/")+1:], nil
}

// ReleaseCharging closes the charging session with the final used
// volume (TS 32.291 §5.2.2.4). 404 is treated as already-gone.
func (c *CHF) ReleaseCharging(ctx context.Context, chargingRef string, usedVolume int64) error {
	c.mu.Lock()
	inner := c.inner
	c.seq++
	seq := c.seq
	c.mu.Unlock()
	if inner == nil {
		return ErrNotStarted
	}
	used := usedVolume
	body := gen.ReleaseChargingDataJSONRequestBody{
		InvocationSequenceNumber: seq,
		InvocationTimeStamp:      time.Now().UTC(),
		NfConsumerIdentification: gen.NFIdentification{NodeFunctionality: gen.NodeFunctionality("SMF")},
		MultipleUnitUsage: &[]gen.MultipleUnitUsage{{
			RatingGroup: c.cfg.RatingGroup,
			UsedUnitContainer: &[]gen.UsedUnitContainer{{
				QuotaManagementIndicator: "QUOTA_MANAGEMENT_SUSPENDED",
				TotalVolume:              &used,
			}},
		}},
	}
	resp, err := inner.ReleaseChargingDataWithResponse(ctx, chargingRef, body)
	if err != nil {
		return fmt.Errorf("client/chf: POST release: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusNoContent, http.StatusNotFound:
		return nil
	default:
		return fmt.Errorf("client/chf: POST release: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
}

// Pool returns the client's connection-pool saturation source, or nil
// before Start. The SMF registers it so a binding label can name this
// SBI path.
func (c *CHF) Pool() *saturation.PoolSource {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.sbi == nil {
		return nil
	}
	return c.sbi.Pool
}
