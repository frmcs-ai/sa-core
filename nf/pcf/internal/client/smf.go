// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file adds the PCF's outbound Npcf_SMPolicyControl_UpdateNotify
// surface (TS 29.512 §4.2.3): the PCF provisions updated policies to
// the NF service consumer (the SMF) without a request, by POSTing an
// SmPolicyNotification to "{notificationUri}/update" — the
// notificationUri the SMF supplied at SM Policy Association
// establishment (TS 29.512 §4.2.3.2).
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// SMFNotifyConfig holds the notify client's HTTP tunables. There is no
// fixed endpoint: the target URI is the per-association notificationUri
// the SMF registered at Create.
type SMFNotifyConfig struct {
	RequestTimeout time.Duration
}

// SMFNotifier is the PCF-side Npcf_SMPolicyControl_UpdateNotify
// client.
type SMFNotifier struct {
	http *http.Client
}

// NewSMFNotifier builds a client.
func NewSMFNotifier(cfg SMFNotifyConfig) *SMFNotifier {
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &SMFNotifier{http: &http.Client{Timeout: cfg.RequestTimeout}}
}

// smPolicyNotification is the Npcf_SMPolicyControl_UpdateNotify body
// (TS 29.512 §4.2.3.2): the updated policies within the
// "smPolicyDecision" attribute and the Individual SM Policy resource
// URI within the "resourceUri" attribute. The generated npcf bindings
// cover the server side only, so the narrow callback shape is declared
// here (mirroring the SMF's server-side declaration).
type smPolicyNotification struct {
	ResourceUri      string                `json:"resourceUri"`
	SmPolicyDecision *gen.SmPolicyDecision `json:"smPolicyDecision,omitempty"`
}

// UpdateNotify POSTs the updated SmPolicyDecision to
// "{notificationUri}/update" (TS 29.512 §4.2.3.2). Success is 200 OK
// or 204 No Content; any other status is an error, with the consumer's
// ProblemDetails cause/detail folded in when the body carries one.
func (s *SMFNotifier) UpdateNotify(ctx context.Context, notificationUri, resourceUri string, decision gen.SmPolicyDecision) error {
	if !strings.HasPrefix(notificationUri, "http://") && !strings.HasPrefix(notificationUri, "https://") {
		return fmt.Errorf("client/smf: notificationUri must start with http(s):// (got %q)", notificationUri)
	}
	body, err := json.Marshal(smPolicyNotification{
		ResourceUri:      resourceUri,
		SmPolicyDecision: &decision,
	})
	if err != nil {
		return fmt.Errorf("client/smf: marshal SmPolicyNotification: %w", err)
	}
	u := strings.TrimRight(notificationUri, "/") + "/update"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("client/smf: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return fmt.Errorf("client/smf: POST update-notify: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	// Error responses carry ProblemDetails (TS 29.512 §4.2.3.2 /
	// TS 29.500 §5.2.7); surface cause+detail when present.
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var pd common.ProblemDetails
	if json.Unmarshal(raw, &pd) == nil && (pd.Cause != nil || pd.Detail != nil) {
		return fmt.Errorf("client/smf: update-notify status=%d cause=%s detail=%s",
			resp.StatusCode, strDeref(pd.Cause), strDeref(pd.Detail))
	}
	return fmt.Errorf("client/smf: update-notify status=%d", resp.StatusCode)
}

func strDeref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
