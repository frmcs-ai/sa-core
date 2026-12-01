// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nnsacf is the AMF-side client for Nnsacf_NSAC
// NumOfUEsUpdate (TS 29.536 §5.2.2.2). The AMF reports a
// registered-UE INCREASE per allowed S-NSSAI before sending
// Registration Accept, and a DECREASE when the UE deregisters, so
// the NSACF's per-slice admission counter tracks reality.
package nnsacf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnsacf_nsac"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the NSACF endpoint + HTTP timeouts.
type Config struct {
	Endpoint       string
	RequestTimeout time.Duration
}

// Client is the AMF-side Nnsacf client.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("nnsacf: Endpoint is empty")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// UpdateNumOfUEs posts one NumOfUEsUpdate for supi covering all the
// given S-NSSAIs with the same flag (INCREASE on registration,
// DECREASE on deregistration). It returns the subset of S-NSSAIs the
// NSACF rejected with MAX_NBR_UE_REACHED (TS 29.536 §6.1.6.3.x);
// empty means every slice was admitted.
func (c *Client) UpdateNumOfUEs(ctx context.Context, supi string, snssais []common.Snssai, flag gen.AcuFlag) ([]common.Snssai, error) {
	if len(snssais) == 0 {
		return nil, nil
	}
	ops := make([]gen.AcuOperationItem, 0, len(snssais))
	for _, sn := range snssais {
		ops = append(ops, gen.AcuOperationItem{Snssai: sn, UpdateFlag: flag})
	}
	reqBody := gen.UeACRequestData{
		UeACRequestInfo: []gen.UeACRequestInfo{{
			Supi:             common.Supi(supi),
			AcuOperationList: ops,
		}},
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("nnsacf: marshal UeACRequestData: %w", err)
	}
	u := strings.TrimRight(c.cfg.Endpoint, "/") + "/nnsacf-nsac/v1/slices/ues"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("nnsacf: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nnsacf: POST: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nnsacf: status=%d", resp.StatusCode)
	}
	var out gen.UeACResponseData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("nnsacf: decode UeACResponseData: %w", err)
	}
	if out.AcuFailureList == nil {
		return nil, nil
	}
	var rejected []common.Snssai
	for _, items := range *out.AcuFailureList {
		for _, it := range items {
			rejected = append(rejected, it.Snssai)
		}
	}
	return rejected, nil
}
