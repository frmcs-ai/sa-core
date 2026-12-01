// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// udm.go — the SMSF's outbound Nudm_UEContextManagement surface
// (TS 29.503 §5.3): register/deregister this SMSF as the UE's serving
// SMSF for 3GPP access, keyed to the SMS activation lifecycle
// (TS 23.502 §4.13.3.1 registration / §4.13.3.2 deregistration).
//
// Two operations are used:
//
//	PUT    /nudm-uecm/v1/{ueId}/registrations/smsf-3gpp-access
//	DELETE /nudm-uecm/v1/{ueId}/registrations/smsf-3gpp-access
//
// Plain JSON over net/http — same two-method rationale as the AMF's
// internal/nausf client.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// UDMConfig holds the UDM endpoint and this SMSF's registration
// identity.
type UDMConfig struct {
	// Endpoint is the UDM SBI base URL (no trailing slash).
	Endpoint string
	// RequestTimeout caps a single HTTP request. Default 5s.
	RequestTimeout time.Duration
	// SmsfInstanceID is this SMSF's NF instance id — the mandatory
	// smsfInstanceId of TS 29.503 Table 6.2.6.2.6-1.
	SmsfInstanceID uuid.UUID
	// MCC/MNC form the mandatory plmnId of Table 6.2.6.2.6-1.
	MCC, MNC string
}

// UDM is the SMSF-side Nudm_UECM client. Safe for concurrent use.
type UDM struct {
	cfg  UDMConfig
	http *http.Client
}

// NewUDM builds a UDM client.
func NewUDM(cfg UDMConfig) (*UDM, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("client/udm: Endpoint is empty")
	}
	if !strings.HasPrefix(cfg.Endpoint, "http://") && !strings.HasPrefix(cfg.Endpoint, "https://") {
		return nil, fmt.Errorf("client/udm: Endpoint must start with http(s):// (got %q)", cfg.Endpoint)
	}
	if cfg.SmsfInstanceID == uuid.Nil {
		return nil, fmt.Errorf("client/udm: SmsfInstanceID is nil")
	}
	if cfg.MCC == "" || cfg.MNC == "" {
		return nil, fmt.Errorf("client/udm: plmnId (MCC/MNC) is required")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &UDM{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

func (u *UDM) regURL(supi string) string {
	return strings.TrimRight(u.cfg.Endpoint, "/") +
		"/nudm-uecm/v1/" + supi + "/registrations/smsf-3gpp-access"
}

// RegisterSMSF PUTs the SmsfRegistration (TS 29.503 §5.3.2.2.5 — SMSF
// Registration for 3GPP Access). smsfSbiSupInd is sent true: this SMSF
// supports SBI-based MT SM transmit ("If the SMSF supports SBI-based
// MT SM transmit, the 'SBI support indication' of the SMSF shall be
// included", §5.3.2.2.5).
func (u *UDM) RegisterSMSF(ctx context.Context, supi string) error {
	if supi == "" {
		return fmt.Errorf("client/udm: supi is empty")
	}
	body, err := json.Marshal(map[string]any{
		"smsfInstanceId": u.cfg.SmsfInstanceID.String(),
		"plmnId":         map[string]string{"mcc": u.cfg.MCC, "mnc": u.cfg.MNC},
		"smsfSbiSupInd":  true,
	})
	if err != nil {
		return fmt.Errorf("client/udm: marshal SmsfRegistration: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.regURL(supi), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("client/udm: build PUT: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := u.http.Do(req)
	if err != nil {
		return fmt.Errorf("client/udm: PUT: %w", err)
	}
	defer resp.Body.Close()
	// §5.3.2.2.5 step 2a: 201 Created or 200 OK.
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("client/udm: PUT status=%d", resp.StatusCode)
	}
	return nil
}

// DeregisterSMSF DELETEs the SMSF registration (TS 29.503 §5.3.2.4.5 —
// SMSF Deregistration for 3GPP Access). Idempotent: a 404 counts as
// success (no registration to remove).
func (u *UDM) DeregisterSMSF(ctx context.Context, supi string) error {
	if supi == "" {
		return fmt.Errorf("client/udm: supi is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.regURL(supi), nil)
	if err != nil {
		return fmt.Errorf("client/udm: build DELETE: %w", err)
	}
	resp, err := u.http.Do(req)
	if err != nil {
		return fmt.Errorf("client/udm: DELETE: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("client/udm: DELETE status=%d", resp.StatusCode)
	}
	return nil
}
