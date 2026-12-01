// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package namf is the SMSF-side client for Namf_Communication
// N1N2MessageTransfer (TS 29.518 §5.2.2.3.1). MT SMS delivery pushes
// the downlink NAS-SMS payload (CP-DATA carrying RP-DATA / SMS-DELIVER)
// to the UE as an N1 5GMM message class SMS (TS 24.501 §5.4.5 — the
// SMS payload rides a DL NAS TRANSPORT the AMF builds).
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

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the AMF endpoint + HTTP timeouts.
type Config struct {
	Endpoint       string
	RequestTimeout time.Duration
}

// Client is the SMSF-side Namf_Communication client.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("namf: Endpoint is empty")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// DeliverSMS pushes a downlink NAS-SMS payload (N1 message class SMS)
// to the UE identified by SUPI via N1N2MessageTransfer. The AMF
// resolves the UE's association (paging it if idle) and relays the N1.
func (c *Client) DeliverSMS(ctx context.Context, supi string, n1 []byte) error {
	req := gen.N1N2MessageTransferReqData{
		N1MessageContainer: &gen.N1MessageContainer{
			N1MessageClass:   gen.N1MessageClassN5GMM,
			N1MessageContent: common.RefToBinaryData{ContentId: "n1SmsMsg"},
		},
	}
	jsonBody, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("namf: marshal N1N2MessageTransferReqData: %w", err)
	}
	ct, body, err := sbi.BuildRelated(jsonBody, []sbi.BinaryPart{
		{ContentID: "n1SmsMsg", ContentType: sbi.ContentType5GNAS, Body: n1},
	})
	if err != nil {
		return fmt.Errorf("namf: build multipart: %w", err)
	}
	u := strings.TrimRight(c.cfg.Endpoint, "/") +
		"/namf-comm/v1/ue-contexts/" + url.PathEscape(supi) + "/n1-n2-messages"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("namf: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", ct)
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return fmt.Errorf("namf: POST n1-n2-messages: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("namf: n1-n2-messages status=%d", resp.StatusCode)
	}
	return nil
}
