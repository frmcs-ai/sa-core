// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// DCCFSink is a Sink that pushes each LoadSample to the DCCF's
// collect-once endpoint (POST {base}/collected-data). It is how a data
// source — an NF Reporter, or the Hubble flow aggregator — delivers
// OAM telemetry into the analytics plane (TS 23.288 §6.2.3.2). Only an
// HTTP POST of JSON; no dependency on the DCCF package.
type DCCFSink struct {
	url     string
	httpCli *http.Client
}

// NewDCCFSink builds a sink for the DCCF data-management base URL
// (e.g. http://dccf:8080/ndccf-datamanagement/v1).
func NewDCCFSink(dccfBaseURL string) *DCCFSink {
	return &DCCFSink{
		url:     strings.TrimRight(dccfBaseURL, "/") + "/collected-data",
		httpCli: &http.Client{Timeout: config.OperatorDuration("HTTP_NOTIFY_TIMEOUT")},
	}
}

// Submit implements Sink.
func (d *DCCFSink) Submit(ctx context.Context, s LoadSample) error {
	body, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("telemetry: encode sample: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("telemetry: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("telemetry: submit to DCCF: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("telemetry: DCCF ingest: unexpected status %d", resp.StatusCode)
	}
	return nil
}
