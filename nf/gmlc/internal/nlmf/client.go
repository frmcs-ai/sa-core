// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nlmf is the GMLC-side client for Nlmf_Location
// DetermineLocation (TS 29.572 §5.2.2.2). A real deployment routes
// GMLC→AMF (Namf_Location)→LMF; this slice takes the direct GMLC→LMF
// path — the LMF's engine and SBI surface are identical either way,
// and the AMF hop (UE reachability, serving-cell hint) is a later
// slice.
package nlmf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nlmf_location"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the LMF endpoint + HTTP timeouts.
type Config struct {
	Endpoint       string
	RequestTimeout time.Duration
}

// Client is the GMLC-side Nlmf client.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("nlmf: Endpoint is empty")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// DetermineLocation posts the InputData and returns the LMF's
// LocationData.
func (c *Client) DetermineLocation(ctx context.Context, in gen.InputData) (*gen.LocationData, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("nlmf: marshal InputData: %w", err)
	}
	u := strings.TrimRight(c.cfg.Endpoint, "/") + "/nlmf-loc/v1/determine-location"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("nlmf: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nlmf: POST: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nlmf: status=%d", resp.StatusCode)
	}
	var out gen.LocationData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("nlmf: decode LocationData: %w", err)
	}
	return &out, nil
}
