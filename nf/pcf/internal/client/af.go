// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file adds the PCF's outbound Npcf_PolicyAuthorization_Notify
// surface (TS 29.514 §4.2.5.2): the PCF notifies the AF of subscribed
// user-plane events by POSTing an EventsNotification to the "notifUri"
// the AF supplied in its "evSubsc" (EventsSubscReqData). There is no
// fixed endpoint — the target is the per-app-session notifUri. Mirrors
// the SMFNotifier convention (the PCF→SMF UpdateNotify client): the
// generated npcf_policyauthorization bindings model the server side, so
// the narrow POST is issued directly here.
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
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// AFNotifyConfig holds the notify client's HTTP tunables.
type AFNotifyConfig struct {
	RequestTimeout time.Duration
}

// AFNotifier is the PCF-side Npcf_PolicyAuthorization_Notify client.
type AFNotifier struct {
	http *http.Client
}

// NewAFNotifier builds a client.
func NewAFNotifier(cfg AFNotifyConfig) *AFNotifier {
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &AFNotifier{http: &http.Client{Timeout: cfg.RequestTimeout}}
}

// Notify POSTs an EventsNotification to the AF's notifUri (TS 29.514
// §4.2.5.2). Success is 200 OK or 204 No Content; any other status is
// an error, with the AF's ProblemDetails cause/detail folded in when
// present.
func (a *AFNotifier) Notify(ctx context.Context, notifUri string, notif pa.EventsNotification) error {
	if !strings.HasPrefix(notifUri, "http://") && !strings.HasPrefix(notifUri, "https://") {
		return fmt.Errorf("client/af: notifUri must start with http(s):// (got %q)", notifUri)
	}
	body, err := json.Marshal(notif)
	if err != nil {
		return fmt.Errorf("client/af: marshal EventsNotification: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, notifUri, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("client/af: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("client/af: POST notify: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var pd common.ProblemDetails
	if json.Unmarshal(raw, &pd) == nil && (pd.Cause != nil || pd.Detail != nil) {
		return fmt.Errorf("client/af: notify status=%d cause=%s detail=%s",
			resp.StatusCode, strDeref(pd.Cause), strDeref(pd.Detail))
	}
	return fmt.Errorf("client/af: notify status=%d", resp.StatusCode)
}
