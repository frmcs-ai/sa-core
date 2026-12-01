// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nnwdaf is the AMF-side consumer of Nnwdaf_AnalyticsInfo
// (TS 29.520 §4.3.2.2 GetAnalytics): a read-only client that fetches
// the NF_LOAD analytics (TS 23.288 §6.5) for nfType AMF. The result
// feeds the NGAP RelativeAMFCapacity (TS 38.413 §9.3.1.32) — the
// closed loop that lets gNBs re-balance UEs across the AMF set from
// the analytics the NWDAF computed over the AMFs' own telemetry.
//
// Plain JSON over net/http, same convention as internal/nausf: one
// GET with two query parameters buys nothing from the generated
// switch-on-status client.
package nnwdaf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the NWDAF endpoint + HTTP timeout.
type Config struct {
	// Endpoint is the NWDAF SBI base URL (no trailing slash).
	Endpoint string
	// RequestTimeout caps a single HTTP request.
	RequestTimeout time.Duration
}

// Client is the AMF-side Nnwdaf_AnalyticsInfo consumer. Safe for
// concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a Client. Returns an error if Endpoint is empty.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("nnwdaf: Endpoint is empty")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// NFLoad is the slice of AnalyticsData (TS 29.520 §5.2.6.2.2,
// narrowed) the capacity loop consumes.
type NFLoad struct {
	// LoadLevel is the NF load level 0..100 (TS 23.288 §6.5).
	LoadLevel int
	// Confidence 0..100 — informational.
	Confidence int
}

// GetNFLoad performs GET /nnwdaf-analyticsinfo/v1/analytics with
// event-id=NF_LOAD and nf-type=AMF (TS 29.520 §4.3.2.2 — the
// analytics info request; the nf-type filter scopes the NF load
// analytics to this NF type per TS 23.288 §6.5).
func (c *Client) GetNFLoad(ctx context.Context) (*NFLoad, error) {
	q := url.Values{}
	q.Set("event-id", "NF_LOAD")
	q.Set("nf-type", "AMF")
	u := strings.TrimRight(c.cfg.Endpoint, "/") + "/nnwdaf-analyticsinfo/v1/analytics?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("nnwdaf: build GET: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nnwdaf: GET: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nnwdaf: status=%d", resp.StatusCode)
	}
	var parsed struct {
		LoadLevel  *int `json:"loadLevel"`
		Confidence *int `json:"confidence"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("nnwdaf: decode AnalyticsData: %w", err)
	}
	if parsed.LoadLevel == nil {
		return nil, errors.New("nnwdaf: AnalyticsData carries no loadLevel")
	}
	out := &NFLoad{LoadLevel: *parsed.LoadLevel}
	if parsed.Confidence != nil {
		out.Confidence = *parsed.Confidence
	}
	return out, nil
}
