// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file adds the PCF's outbound Namf_Communication surface used to
// deliver UE policy (URSP) to a UE: N1N2MessageTransfer with N1
// message class UPDP (UE policy delivery protocol, TS 29.518
// §6.1.6.3.11 / TS 23.502 §4.2.4.3).
package client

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
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// AMFConfig holds the AMF endpoint + HTTP timeouts.
type AMFConfig struct {
	Endpoint       string
	RequestTimeout time.Duration
}

// AMF is the PCF-side Namf_Communication client.
type AMF struct {
	cfg  AMFConfig
	http *http.Client
}

// NewAMF builds a client.
func NewAMF(cfg AMFConfig) (*AMF, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("client/amf: Endpoint required")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &AMF{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// DeliverUEPolicy pushes a UE policy container (MANAGE UE POLICY
// COMMAND, TS 24.501 §D.5.1) to the UE identified by SUPI via
// N1N2MessageTransfer, N1 message class UPDP.
func (a *AMF) DeliverUEPolicy(ctx context.Context, supi string, container []byte) error {
	req := namf.N1N2MessageTransferReqData{
		N1MessageContainer: &namf.N1MessageContainer{
			N1MessageClass:   namf.N1MessageClass("UPDP"),
			N1MessageContent: common.RefToBinaryData{ContentId: "uePolicy"},
		},
	}
	jsonBody, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("client/amf: marshal N1N2MessageTransferReqData: %w", err)
	}
	ct, body, err := sbi.BuildRelated(jsonBody, []sbi.BinaryPart{
		{ContentID: "uePolicy", ContentType: sbi.ContentType5GNAS, Body: container},
	})
	if err != nil {
		return fmt.Errorf("client/amf: build multipart: %w", err)
	}
	u := strings.TrimRight(a.cfg.Endpoint, "/") +
		"/namf-comm/v1/ue-contexts/" + url.PathEscape(supi) + "/n1-n2-messages"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("client/amf: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", ct)
	resp, err := a.http.Do(httpReq)
	if err != nil {
		return fmt.Errorf("client/amf: POST n1-n2-messages: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("client/amf: n1-n2-messages status=%d", resp.StatusCode)
	}
	return nil
}
