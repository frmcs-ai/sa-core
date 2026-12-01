// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package client holds the NWDAF's outbound SBI clients. The DCCF
// client retrieves collected data (Ndccf_DataManagement_Fetch,
// TS 29.574 §4.2.2.5) so the AnLF computes analytics over data the DCCF
// collected once, rather than hitting every source itself (TS 23.288
// §5A.2 / §6.2 — data collection via the DCCF).
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// ErrNoData is returned when the DCCF holds no collected data for the
// requested NF type.
var ErrNoData = errors.New("client/dccf: no collected data")

// DCCF fetches collected telemetry from the DCCF.
type DCCF struct {
	endpoint string // base URL, e.g. http://dccf:8080/ndccf-dm/v1
	httpCli  *http.Client
}

// NewDCCF builds a DCCF client. endpoint is the DCCF's data-management
// base URL (the collected-data resource is mounted under it).
func NewDCCF(endpoint string) *DCCF {
	return &DCCF{
		endpoint: strings.TrimRight(endpoint, "/"),
		httpCli:  &http.Client{Timeout: config.OperatorDuration("HTTP_NOTIFY_TIMEOUT")},
	}
}

// collectedData mirrors the DCCF's collected-data document.
type collectedData struct {
	Samples []telemetry.LoadSample `json:"samples"`
}

// CollectedData retrieves the collected load samples for an NF type.
// Returns ErrNoData on a 404 (nothing collected yet).
func (c *DCCF) CollectedData(ctx context.Context, subject string) ([]telemetry.LoadSample, error) {
	url := c.endpoint + "/collected-data/" + subject
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("client/dccf: build request: %w", err)
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client/dccf: fetch %s: %w", subject, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		var cd collectedData
		if err := json.NewDecoder(resp.Body).Decode(&cd); err != nil {
			return nil, fmt.Errorf("client/dccf: decode collected data: %w", err)
		}
		return cd.Samples, nil
	case http.StatusNotFound:
		return nil, ErrNoData
	default:
		return nil, fmt.Errorf("client/dccf: fetch %s: unexpected status %d", subject, resp.StatusCode)
	}
}
