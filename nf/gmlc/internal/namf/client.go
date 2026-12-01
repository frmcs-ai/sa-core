// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package namf is the GMLC-side client for Namf_Location
// ProvidePositioningInfo (TS 29.518 §5.5.2.2) — the spec-shaped
// GMLC→AMF hop of the 5GC-MT-LR chain: the serving AMF validates the
// UE context and triggers the LMF. Plain JSON over net/http, same
// convention as the other per-NF internal clients.
package namf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_location"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// ErrUENotFound reports a 404 from the AMF — the ueContextId names a
// UE this AMF does not serve (TS 29.518 §6.4.7 CONTEXT_NOT_FOUND).
var ErrUENotFound = errors.New("namf: UE context not found")

// Config holds the AMF endpoint + HTTP timeouts.
type Config struct {
	// Endpoint is the AMF SBI base URL (no trailing slash).
	// Example: "http://amf.5gc.svc.cluster.local:8080".
	Endpoint string
	// RequestTimeout caps a single HTTP request.
	RequestTimeout time.Duration
}

// Client is the GMLC-side Namf_Location client. Safe for concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a Client. Returns an error if Endpoint is empty.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("namf: Endpoint is empty")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// ProvidePositioningInfo posts the RequestPosInfo to the AMF's
// provide-pos-info custom operation (TS 29.518 §6.4.3.2.4.2) for the
// given ueContextId (the target's SUPI — or GPSI, which this AMF does
// not index) and returns the ProvidePosInfoExt. A 404 maps to
// ErrUENotFound.
func (c *Client) ProvidePositioningInfo(ctx context.Context, ueContextID string, in gen.RequestPosInfo) (*gen.ProvidePosInfoExt, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("namf: marshal RequestPosInfo: %w", err)
	}
	u := strings.TrimRight(c.cfg.Endpoint, "/") +
		"/namf-loc/v1/" + url.PathEscape(ueContextID) + "/provide-pos-info"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("namf: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("namf: POST: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("namf: ueContextId %s: %w", ueContextID, ErrUENotFound)
	default:
		return nil, fmt.Errorf("namf: status=%d", resp.StatusCode)
	}
	var out gen.ProvidePosInfoExt
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("namf: decode ProvidePosInfoExt: %w", err)
	}
	return &out, nil
}
