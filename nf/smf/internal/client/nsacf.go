// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file adds the SMF's outbound Nnsacf_NSAC surface: the
// NumOfPDUsUpdate PDU-session admission operation (TS 29.536 §5.2.2.3).
// The SMF reports an INCREASE at PDU Session Establishment and a
// DECREASE at release so the NSACF's per-slice PDU-session counter
// tracks reality.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnsacf_nsac"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// ErrNSACFNotStarted is returned by operations before Start or after Stop.
var ErrNSACFNotStarted = errors.New("client/nsacf: not started")

// NSACFConfig holds the NSACF client's HTTP tunables.
type NSACFConfig struct {
	Endpoint        string
	RequestTimeout  time.Duration
	DialTimeout     time.Duration
	IdleConnTimeout time.Duration

	// NFPool selects an NSACF instance per request (TS 23.501 Annex E
	// Model B). The transport remains HTTP/2 for both pooled and static
	// endpoints, as required by TS 29.500 V19.6.0 §5.2.1.
	NFPool *nfpool.Pool
}

// Validate checks the required endpoint and bounded transport timers.
func (c NSACFConfig) Validate() error {
	if c.Endpoint == "" && c.NFPool == nil {
		return errors.New("client/nsacf: Endpoint or NFPool required")
	}
	if c.Endpoint != "" && !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return fmt.Errorf("client/nsacf: Endpoint must start with http(s):// (got %q)", c.Endpoint)
	}
	if c.RequestTimeout <= 0 {
		return errors.New("client/nsacf: RequestTimeout must be > 0")
	}
	if c.DialTimeout <= 0 {
		return errors.New("client/nsacf: DialTimeout must be > 0")
	}
	return nil
}

// NSACF is the SMF-side Nnsacf_NSAC client.
type NSACF struct {
	cfg NSACFConfig

	mu      sync.RWMutex
	httpCli *http.Client
	// sbi owns the mandatory HTTP/2 transport and its saturation source.
	sbi *saturation.SBITransport
}

// NewNSACF constructs an unstarted client.
func NewNSACF(cfg NSACFConfig) (*NSACF, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &NSACF{cfg: cfg}, nil
}

// Name implements lifecycle.Component.
func (c *NSACF) Name() string { return "nsacf-client" }

// Start installs the shared SBI transport. TS 29.500 V19.6.0
// §5.2.1 requires HTTP/2 on service-based interfaces; Nnsacf is not
// permitted to fall back to HTTP/1.1 when the peer is misconfigured.
func (c *NSACF) Start(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpCli != nil {
		return errors.New("client/nsacf: Start called twice")
	}
	c.sbi = saturation.NewSBITransport("smf-nnsacf", saturation.SBITransportConfig{
		DialTimeout: c.cfg.DialTimeout, IdleConnTimeout: c.cfg.IdleConnTimeout,
	})
	c.httpCli = &http.Client{
		Timeout:   c.cfg.RequestTimeout,
		Transport: nfpool.Balance(c.cfg.NFPool, c.sbi.RoundTripper),
	}
	return nil
}

// Stop releases both HTTP/1.1/TLS and h2c idle connections owned by
// the shared transport. It is safe to call more than once.
func (c *NSACF) Stop(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpCli == nil {
		return nil
	}
	if c.sbi != nil {
		c.sbi.CloseIdleConnections()
	}
	c.httpCli = nil
	return nil
}

// UpdateNumOfPDUs posts one NumOfPDUsUpdate (TS 29.536 §5.2.2.3) for a
// single PDU session on one S-NSSAI. increase=true reports an
// establishment, false a release. Returns admitted=false when the
// NSACF refused the INCREASE (slice at its PDU-session ceiling).
func (c *NSACF) UpdateNumOfPDUs(ctx context.Context, supi string, pduSessionID int, snssai common.Snssai, increase bool) (admitted bool, err error) {
	c.mu.RLock()
	httpCli := c.httpCli
	c.mu.RUnlock()
	if httpCli == nil {
		return false, ErrNSACFNotStarted
	}

	flag := gen.AcuFlag("INCREASE")
	if !increase {
		flag = gen.AcuFlag("DECREASE")
	}
	reqBody := gen.PduACRequestData{
		PduACRequestInfo: []gen.PduACRequestInfo{{
			Supi:         common.Supi(supi),
			AnType:       gen.AccessType("3GPP_ACCESS"),
			PduSessionId: pduSessionID,
			AcuOperationList: []gen.AcuOperationItem{{
				Snssai:     snssai,
				UpdateFlag: flag,
			}},
		}},
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return false, fmt.Errorf("client/nsacf: marshal PduACRequestData: %w", err)
	}
	ctx, base, err := nfpool.ResolveBaseURL(ctx, c.cfg.NFPool, c.cfg.Endpoint)
	if err != nil {
		return false, fmt.Errorf("client/nsacf: resolve producer: %w", err)
	}
	u := base + "/nnsacf-nsac/v1/slices/pdus"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return false, fmt.Errorf("client/nsacf: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpCli.Do(req)
	if err != nil {
		return false, fmt.Errorf("client/nsacf: POST: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return false, fmt.Errorf("client/nsacf: status=%d", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNoContent {
		return true, nil
	}
	var out gen.PduACResponseData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, fmt.Errorf("client/nsacf: decode PduACResponseData: %w", err)
	}
	// Any failure entry means this S-NSSAI was rejected.
	if out.AcuFailureList != nil && len(*out.AcuFailureList) > 0 {
		return false, nil
	}
	return true, nil
}

// Pool exposes the shared transport's request saturation source.
func (c *NSACF) Pool() *saturation.PoolSource {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.sbi == nil {
		return nil
	}
	return c.sbi.Pool
}
