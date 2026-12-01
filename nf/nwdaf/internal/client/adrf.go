// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package client wraps the NWDAF's outbound SBI surface: the ADRF
// (Nadrf_DataManagement, TS 29.575). The NWDAF (AnLF) persists the
// analytics it computes into the ADRF so historical analytics survive
// beyond the NWDAF's own cache (TS 23.288 §6.2.3.2 — analytics
// history storage).
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nadrf_datamanagement"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// ADRFConfig holds the ADRF endpoint + HTTP timeouts.
type ADRFConfig struct {
	Endpoint       string
	RequestTimeout time.Duration
}

// ADRF is the NWDAF-side Nadrf_DataManagement client.
type ADRF struct {
	cfg  ADRFConfig
	http *http.Client
}

// NewADRF builds a client.
func NewADRF(cfg ADRFConfig) (*ADRF, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("client/adrf: Endpoint required")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &ADRF{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// Store persists one analytics record in the ADRF (TS 29.575
// §4.2.2.2 StorageRequest). dataSetId groups the record (e.g. the
// analytics id); payload is the opaque serialised analytics JSON.
func (a *ADRF) Store(ctx context.Context, dataSetId, desc, payload string) error {
	body := gen.NadrfDataStoreRecord{
		DataSetTag: gen.DataSetTag{DataSetId: dataSetId, DataSetDesc: &desc},
		Payload:    &payload,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("client/adrf: marshal record: %w", err)
	}
	u := strings.TrimRight(a.cfg.Endpoint, "/") + "/nadrf-datamanagement/v1/data-store-records"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("client/adrf: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("client/adrf: POST: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("client/adrf: status=%d", resp.StatusCode)
	}
	return nil
}
