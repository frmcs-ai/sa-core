// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package dnaaa is the SMF's DN-AAA leg for PDU-session secondary
// authentication/authorization (TS 23.502 §4.3.2.3, TS 33.501 §11.1):
// the SMF acts as the EAP Authenticator (RFC 3748) and relays EAP
// payloads between the UE (NAS EAP message IE) and the DN-AAA server.
//
// HONESTY — transport stand-in: 3GPP TS 29.561 specifies the
// standard N6 interworking with a DN-AAA server (RADIUS/Diameter,
// carried via the UPF). Neither TS 29.561 nor the RADIUS RFCs are in
// the local spec corpus, so this package implements the DN-AAA leg
// as a minimal HTTP/JSON adapter INTERNAL to this codebase that
// carries the EAP payloads opaquely — a documented non-standard
// SBI-boundary stand-in, same posture as the repo's other documented
// stand-ins. The EAP conversation itself (framing, method, result
// semantics) is fully grounded in RFC 3748; swapping this adapter
// for a RADIUS transport later changes no SMF-side EAP logic.
//
// Wire shape:
//
//	POST {base}/dn-aaa/v1/sessions
//	  {"supi","gpsi","dnn","ueIpv4"} → 201
//	  {"sessionId","result","eapMessage"(base64)}
//	POST {base}/dn-aaa/v1/sessions/{id}/eap
//	  {"eapMessage"} → 200
//	  {"result","eapMessage","authorizationData"?}
//
// result ∈ CHALLENGE (eapMessage = next EAP-Request), SUCCESS
// (eapMessage = EAP-Success, RFC 3748 §4.2), FAILURE (EAP-Failure).
package dnaaa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Result is the DN-AAA's disposition of one EAP exchange.
type Result string

// Exchange dispositions.
const (
	ResultChallenge Result = "CHALLENGE"
	ResultSuccess   Result = "SUCCESS"
	ResultFailure   Result = "FAILURE"
)

// Exchange is the DN-AAA's answer to one Start/Continue call.
type Exchange struct {
	// SessionID correlates the EAP conversation across calls.
	SessionID string
	// Result is the disposition; CHALLENGE means more rounds follow.
	Result Result
	// EAP is the next EAP packet to deliver to the UE: an
	// EAP-Request on CHALLENGE, EAP-Success / EAP-Failure otherwise.
	// Opaque to the SMF (TS 33.501 §11.1.1 pass-through role).
	EAP []byte
	// AuthorizationData is optional DN authorization data returned
	// with SUCCESS (TS 33.501 §11.1.2 step 13: the DN-AAA "may send
	// additional authorization information").
	AuthorizationData map[string]string
}

// Config holds the DN-AAA client's HTTP tunables.
type Config struct {
	Endpoint       string
	RequestTimeout time.Duration
}

// Client is the SMF-side DN-AAA adapter.
type Client struct {
	cfg  Config
	http *http.Client
}

// New constructs a client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("dnaaa: Endpoint required")
	}
	if !strings.HasPrefix(cfg.Endpoint, "http://") && !strings.HasPrefix(cfg.Endpoint, "https://") {
		return nil, fmt.Errorf("dnaaa: Endpoint must start with http(s):// (got %q)", cfg.Endpoint)
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// startRequest / exchangeRequest / exchangeResponse are the adapter's
// JSON bodies ([]byte fields ride as base64 per encoding/json).
type startRequest struct {
	Supi   string `json:"supi"`
	Gpsi   string `json:"gpsi,omitempty"`
	Dnn    string `json:"dnn"`
	UeIpv4 string `json:"ueIpv4,omitempty"`
}

type exchangeRequest struct {
	EapMessage []byte `json:"eapMessage"`
}

type exchangeResponse struct {
	SessionID         string            `json:"sessionId,omitempty"`
	Result            Result            `json:"result"`
	EapMessage        []byte            `json:"eapMessage"`
	AuthorizationData map[string]string `json:"authorizationData,omitempty"`
}

// Start opens an EAP conversation for one PDU session. Per TS 33.501
// §11.1.2 step 8 the SMF notifies the DN-AAA server with the GPSI (if
// available) and the UE's allocated IP address; the DN-specific
// identity round (steps 9–10) is folded into this call — the adapter
// hands the identity material to the server, which answers with the
// first method EAP-Request (or an immediate SUCCESS when the DN has
// the UE pre-authorized, the step-7 skip).
func (c *Client) Start(ctx context.Context, supi, gpsi, dnn, ueIPv4 string) (Exchange, error) {
	return c.post(ctx, "/dn-aaa/v1/sessions", startRequest{Supi: supi, Gpsi: gpsi, Dnn: dnn, UeIpv4: ueIPv4})
}

// Continue relays the UE's EAP-Response (opaque bytes from the NAS
// EAP message IE) and returns the DN-AAA's next move.
func (c *Client) Continue(ctx context.Context, sessionID string, eapResponse []byte) (Exchange, error) {
	if sessionID == "" {
		return Exchange{}, errors.New("dnaaa: sessionID required")
	}
	ex, err := c.post(ctx, "/dn-aaa/v1/sessions/"+sessionID+"/eap", exchangeRequest{EapMessage: eapResponse})
	if err != nil {
		return Exchange{}, err
	}
	if ex.SessionID == "" {
		ex.SessionID = sessionID
	}
	return ex, nil
}

func (c *Client) post(ctx context.Context, path string, body any) (Exchange, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return Exchange{}, fmt.Errorf("dnaaa: marshal: %w", err)
	}
	u := strings.TrimRight(c.cfg.Endpoint, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return Exchange{}, fmt.Errorf("dnaaa: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return Exchange{}, fmt.Errorf("dnaaa: POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return Exchange{}, fmt.Errorf("dnaaa: POST %s: status=%d", path, resp.StatusCode)
	}
	var out exchangeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Exchange{}, fmt.Errorf("dnaaa: decode response: %w", err)
	}
	switch out.Result {
	case ResultChallenge, ResultSuccess, ResultFailure:
	default:
		return Exchange{}, fmt.Errorf("dnaaa: unknown result %q", out.Result)
	}
	if len(out.EapMessage) == 0 {
		return Exchange{}, errors.New("dnaaa: response without eapMessage")
	}
	return Exchange{
		SessionID:         out.SessionID,
		Result:            out.Result,
		EAP:               out.EapMessage,
		AuthorizationData: out.AuthorizationData,
	}, nil
}
