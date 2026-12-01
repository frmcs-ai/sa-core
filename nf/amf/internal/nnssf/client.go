// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nnssf is the AMF-side client for Nnssf_NSSelection
// (TS 29.531 §5.2). The AMF calls NSSelectionGet during initial
// registration to obtain the AllowedNSSAI for a UE at a given TAI.
//
// Encoding: the NSSF (per free5gc/open5gs operator convention)
// accepts URL-escaped JSON for the `tai` and
// `slice-info-request-for-registration` query parameters — see the
// matching note in nf/nssf/internal/server/server.go. The AMF
// matches that encoding here.
package nnssf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the NSSF endpoint + HTTP timeouts.
type Config struct {
	Endpoint       string
	RequestTimeout time.Duration
}

// Client is the AMF-side Nnssf client.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("nnssf: Endpoint is empty")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// Snssai mirrors TS 29.571.
type Snssai struct {
	SST int    `json:"sst"`
	SD  string `json:"sd,omitempty"`
}

// Tai mirrors the generated gen.Tai.
type Tai struct {
	PlmnId struct {
		Mcc string `json:"mcc"`
		Mnc string `json:"mnc"`
	} `json:"plmnId"`
	Tac string `json:"tac"`
}

// SliceInfoForRegistration is the request payload.
type SliceInfoForRegistration struct {
	RequestedNssai  []Snssai           `json:"requestedNssai,omitempty"`
	SubscribedNssai []SubscribedSnssai `json:"subscribedNssai,omitempty"`
}

// SubscribedSnssai pairs an S-NSSAI with the default-indication flag.
type SubscribedSnssai struct {
	SubscribedSnssai  Snssai `json:"subscribedSnssai"`
	DefaultIndication bool   `json:"defaultIndication,omitempty"`
}

// AuthorizedNetworkSliceInfo is the response.
type AuthorizedNetworkSliceInfo struct {
	AllowedNssaiList []AllowedNssai `json:"allowedNssaiList,omitempty"`
	TargetAmfSet     string         `json:"targetAmfSet,omitempty"`
	RejectedInPlmn   []Snssai       `json:"rejectedNssaiInPlmn,omitempty"`
}

// AllowedNssai groups allowed S-NSSAIs by access type.
type AllowedNssai struct {
	AccessType        string          `json:"accessType"`
	AllowedSnssaiList []AllowedSnssai `json:"allowedSnssaiList"`
}

// AllowedSnssai is a single allowed S-NSSAI plus optional mapped HPLMN.
type AllowedSnssai struct {
	AllowedSnssai    Snssai  `json:"allowedSnssai"`
	MappedHomeSnssai *Snssai `json:"mappedHomeSnssai,omitempty"`
}

// Select calls NSSelectionGet. Returns the authorised slice info on
// success, or ErrNoSlice for HTTP 403 (NO_NETWORK_SLICE_AVAILABLE).
func (c *Client) Select(ctx context.Context, nfType string, nfID uuid.UUID, tai Tai, info SliceInfoForRegistration) (*AuthorizedNetworkSliceInfo, error) {
	taiJSON, err := json.Marshal(tai)
	if err != nil {
		return nil, fmt.Errorf("nnssf: marshal tai: %w", err)
	}
	infoJSON, err := json.Marshal(info)
	if err != nil {
		return nil, fmt.Errorf("nnssf: marshal slice-info: %w", err)
	}
	q := url.Values{}
	q.Set("nf-type", nfType)
	q.Set("nf-id", nfID.String())
	q.Set("tai", string(taiJSON))
	q.Set("slice-info-request-for-registration", string(infoJSON))

	u := strings.TrimRight(c.cfg.Endpoint, "/") +
		"/nnssf-nsselection/v2/network-slice-information?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("nnssf: build GET: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nnssf: GET: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		var out AuthorizedNetworkSliceInfo
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return nil, fmt.Errorf("nnssf: decode: %w", err)
		}
		return &out, nil
	case http.StatusForbidden:
		return nil, ErrNoSlice
	default:
		return nil, fmt.Errorf("nnssf: status=%d", resp.StatusCode)
	}
}

// ErrNoSlice maps to TS 29.531 §6.1.7.3 cause NO_NETWORK_SLICE_AVAILABLE.
var ErrNoSlice = errors.New("nnssf: no network slice available")
