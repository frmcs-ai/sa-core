// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package client holds the SMSF's outbound Nchf_ConvergedCharging
// surface (TS 32.291) — the SMSF is the charging trigger for the SMS
// event (TS 32.291 §6.1.6.3.4 Table 6.1.6.3.4-1 lists SMSF as an
// NF-consumer NodeFunctionality).
//
// The CHF models charging as sessions (Create/Update/Release); an SMS
// is a one-shot event, so ChargeSMS brackets the event with a
// Create+Release pair — one charging session, one unit, one CDR per
// delivered short message. The unit semantics (1 unit = 1 short
// message, distinguished MO vs MT by rating group) are an operational
// choice: the SMS-specific charging triggers of TS 32.274 are not in
// the local spec corpus, so this file grounds only the Nchf API usage
// in TS 32.291.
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

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nchf_convergedcharging"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// ErrNotStarted is returned by operations before Start.
var ErrNotStarted = errors.New("client/chf: not started")

// CHFConfig holds the CHF client's HTTP tunables.
type CHFConfig struct {
	Endpoint        string
	RequestTimeout  time.Duration
	DialTimeout     time.Duration
	IdleConnTimeout time.Duration
	// RatingGroupMO / RatingGroupMT are the rating groups SMS events
	// are charged against (MO and MT tariffs differ operationally).
	RatingGroupMO int
	RatingGroupMT int
	Logger        *slog.Logger
}

// Validate the config.
func (c CHFConfig) Validate() error {
	if c.Endpoint == "" {
		return errors.New("client/chf: Endpoint required")
	}
	if !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return fmt.Errorf("client/chf: Endpoint must start with http(s):// (got %q)", c.Endpoint)
	}
	if c.RequestTimeout <= 0 {
		return errors.New("client/chf: RequestTimeout must be > 0")
	}
	if c.DialTimeout <= 0 {
		return errors.New("client/chf: DialTimeout must be > 0")
	}
	return nil
}

// CHF is the platform-shaped Nchf_ConvergedCharging client.
type CHF struct {
	cfg    CHFConfig
	logger *slog.Logger

	mu      sync.RWMutex
	httpCli *http.Client
	inner   *gen.ClientWithResponses
	seq     int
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
	if cfg.RatingGroupMO == 0 {
		cfg.RatingGroupMO = 20
	}
	if cfg.RatingGroupMT == 0 {
		cfg.RatingGroupMT = 21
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
	httpCli := &http.Client{
		Timeout: c.cfg.RequestTimeout,
		Transport: &http.Transport{
			DialContext:       (&net.Dialer{Timeout: c.cfg.DialTimeout}).DialContext,
			IdleConnTimeout:   c.cfg.IdleConnTimeout,
			ForceAttemptHTTP2: true,
		},
	}
	server := strings.TrimRight(c.cfg.Endpoint, "/") + "/nchf-convergedcharging/v3"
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
	if tr, ok := c.httpCli.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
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
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.cfg.Endpoint, nil)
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

// ChargeSMS charges one SMS event for the SUPI: Create opens the
// charging session requesting 1 unit (TS 32.291 §5.2.2.2), Release
// closes it reporting 1 unit used (TS 32.291 §5.2.2.4) — the CHF
// writes the per-event CDR at release. mo selects the MO vs MT rating
// group. Returns the chargingDataRef of the closed session (the CDR
// key).
func (c *CHF) ChargeSMS(ctx context.Context, supi string, mo bool) (string, error) {
	c.mu.Lock()
	inner := c.inner
	c.seq++
	seq := c.seq
	c.mu.Unlock()
	if inner == nil {
		return "", ErrNotStarted
	}
	ratingGroup := c.cfg.RatingGroupMT
	if mo {
		ratingGroup = c.cfg.RatingGroupMO
	}

	// Create — one requested unit (1 unit = 1 short message).
	oneUnit := int64(1)
	createBody := gen.CreateChargingDataJSONRequestBody{
		InvocationSequenceNumber: seq,
		InvocationTimeStamp:      time.Now().UTC(),
		SubscriberIdentifier:     &supi,
		// SMSF is a defined NodeFunctionality (TS 32.291 §6.1.6.3.4).
		NfConsumerIdentification: gen.NFIdentification{NodeFunctionality: gen.NodeFunctionality("SMSF")},
		MultipleUnitUsage: &[]gen.MultipleUnitUsage{{
			RatingGroup:   ratingGroup,
			RequestedUnit: &gen.RequestedUnit{TotalVolume: &oneUnit},
		}},
	}
	createResp, err := inner.CreateChargingDataWithResponse(ctx, createBody)
	if err != nil {
		return "", fmt.Errorf("client/chf: POST chargingdata: %w", err)
	}
	if createResp.HTTPResponse.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("client/chf: POST chargingdata: unexpected status %d", createResp.HTTPResponse.StatusCode)
	}
	loc := createResp.HTTPResponse.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("client/chf: 201 without Location header")
	}
	ref := loc[strings.LastIndex(loc, "/")+1:]

	// Release — report the one used unit; the CHF writes the CDR.
	c.mu.Lock()
	c.seq++
	seq = c.seq
	c.mu.Unlock()
	used := oneUnit
	releaseBody := gen.ReleaseChargingDataJSONRequestBody{
		InvocationSequenceNumber: seq,
		InvocationTimeStamp:      time.Now().UTC(),
		NfConsumerIdentification: gen.NFIdentification{NodeFunctionality: gen.NodeFunctionality("SMSF")},
		MultipleUnitUsage: &[]gen.MultipleUnitUsage{{
			RatingGroup: ratingGroup,
			UsedUnitContainer: &[]gen.UsedUnitContainer{{
				QuotaManagementIndicator: "QUOTA_MANAGEMENT_SUSPENDED",
				TotalVolume:              &used,
			}},
		}},
	}
	relResp, err := inner.ReleaseChargingDataWithResponse(ctx, ref, releaseBody)
	if err != nil {
		return "", fmt.Errorf("client/chf: POST release: %w", err)
	}
	if relResp.HTTPResponse.StatusCode != http.StatusNoContent {
		return "", fmt.Errorf("client/chf: POST release: unexpected status %d", relResp.HTTPResponse.StatusCode)
	}
	return ref, nil
}
