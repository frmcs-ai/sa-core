// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nausf is the AMF-side client for Nausf_UEAuthentication
// (TS 29.509). Two operations are used in slice 2b:
//
//	POST /nausf-auth/v1/ue-authentications
//	PUT  /nausf-auth/v1/ue-authentications/{authCtxId}/5g-aka-confirmation
//
// We talk plain JSON over net/http rather than going through the
// generated oapi-codegen client. Two reasons:
//
//  1. The gen client surfaces responses as typed switch-on-status
//     structs, which adds noise on the call site for a two-method API.
//  2. The AMF consumes the success model plus standards-defined
//     ProblemDetails errors through ProblemError below. Keeping that
//     small boundary explicit prevents an SBI cause from being lost
//     before the NAS procedure selects its 5GMM response.
package nausf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// Application-error causes used by Nausf_UEAuthentication. These are
// protocol values, not deployment configuration (TS 29.509 §6.1.7.3).
const (
	CauseServingNetworkNotAuthorized = "SERVING_NETWORK_NOT_AUTHORIZED"
	CauseUserNotFound                = "USER_NOT_FOUND"
)

// ProblemError preserves a TS 29.500 ProblemDetails response across the
// AMF's Nausf client boundary. Callers must select NAS behaviour from the
// application cause, rather than guessing from a status code or error text.
type ProblemError struct {
	Operation  string
	StatusCode int
	Cause      string
	Detail     string
}

func (e *ProblemError) Error() string {
	if e.Cause != "" {
		return fmt.Sprintf("nausf: %s status=%d cause=%s", e.Operation, e.StatusCode, e.Cause)
	}
	return fmt.Sprintf("nausf: %s status=%d", e.Operation, e.StatusCode)
}

// IsProblemCause reports whether err contains the exact TS 29.509
// application-error cause. errors.As keeps the classification intact when
// higher layers add procedure context with %w.
func IsProblemCause(err error, cause string) bool {
	var problem *ProblemError
	return errors.As(err, &problem) && problem.Cause == cause
}

// Config holds the AUSF endpoint and HTTP timeouts.
type Config struct {
	// Endpoint is the AUSF SBI base URL (no trailing slash).
	// Example: "http://ausf.5gc.svc.cluster.local:8080".
	Endpoint string
	// RequestTimeout caps a single HTTP request.
	RequestTimeout time.Duration
	// BearerToken, when set, supplies an OAuth2 access token (NRF
	// Nnrf_AccessToken, Phase 4) attached as `Authorization: Bearer`
	// on every request. Nil = no token (legacy open SBI).
	BearerToken func(ctx context.Context) (string, error)

	// NFPool selects a AUSF INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil sends every request to Endpoint, which under h2c
	// means one connection to one producer pod for this process's
	// lifetime -- the concentration measured at 8-SMF-replicas-reached-
	// by-3 and a 3-replica UDR fleet at 99.7% on one pod.
	NFPool *nfpool.Pool
}

// Client is the AMF-side Nausf client. Safe for concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
	sbi  *saturation.SBITransport
}

// New builds a Client. Static endpoint mode and NRF discovery mode are
// mutually exclusive at request routing time; NFPool always takes precedence
// and fails closed until it has a selectable AUSF instance.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" && cfg.NFPool == nil {
		return nil, fmt.Errorf("nausf: Endpoint or NFPool is required")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	// Pooled + instrumented; DefaultTransport keeps 2 idle conns per host.
	sbi := saturation.NewSBITransport("amf-nausf", saturation.SBITransportConfig{})
	return &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: cfg.RequestTimeout, Transport: nfpool.Balance(cfg.NFPool, sbi.RoundTripper)},
		sbi:  sbi,
	}, nil
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	ctx, base, err := nfpool.ResolveBaseURL(ctx, c.cfg.NFPool, c.cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	return http.NewRequestWithContext(ctx, method, base+path, body)
}

// Pool returns the client's connection-pool saturation source.
func (c *Client) Pool() *saturation.PoolSource { return c.sbi.Pool }

// AuthenticationVector is the AMF-facing flat view of UEAuthenticationCtx
// for 5G-AKA. The TS 29.509 model carries this as
// `UEAuthenticationCtx.5gAuthData (Av5gAka)` plus a self-link href whose
// final path segment is the auth-context id the AMF must echo back
// on the 5G-AKA confirmation.
type AuthenticationVector struct {
	// AuthCtxID is the AUSF-assigned identifier for this auth run.
	// Extracted from _links."5g-aka".href — the AMF will PUT
	// confirmation to /{authCtxID}/5g-aka-confirmation.
	AuthCtxID string
	// RAND, AUTN, HxresStar from Av5gAka.
	RAND      []byte
	AUTN      []byte
	HxresStar []byte // truncated SHA-256(RAND || RES*) — AMF cheap reject
}

// AuthResult is the outcome of the 5G-AKA confirmation. Currently
// only success is consumed by the AMF; failure paths surface as a
// returned error from Confirm5GAKA.
type AuthResult struct {
	// SUPI is the canonical subscriber identifier returned by AUSF
	// after successful authentication.
	SUPI string
	// KSEAF is the 32-byte anchor key the AMF uses to derive K_AMF.
	KSEAF []byte
}

// Authenticate calls POST /ue-authentications. Returns the
// AuthenticationVector on the 5G-AKA branch. Errors propagate any
// HTTP or JSON failure.
func (c *Client) Authenticate(ctx context.Context, supiOrSuci, servingNetworkName string) (*AuthenticationVector, error) {
	return c.authenticate(ctx, supiOrSuci, servingNetworkName, nil)
}

// AuthenticateResync calls POST /ue-authentications with the
// TS 29.509 §6.1.6.2.2 resynchronizationInfo (the RAND of the failed
// challenge + the UE's AUTS, TS 33.102 §6.3.5): the AUSF forwards it
// to the UDM, which recovers SQN_MS, re-synchronises and mints a
// fresh vector. Used on an AUTHENTICATION FAILURE with 5GMM cause
// #21 "synch failure" (TS 24.501 §5.4.1.3.7 item f).
func (c *Client) AuthenticateResync(ctx context.Context, supiOrSuci, servingNetworkName string, rand, auts []byte) (*AuthenticationVector, error) {
	if len(rand) != 16 {
		return nil, fmt.Errorf("nausf: resync RAND length=%d, want 16", len(rand))
	}
	if len(auts) != 14 {
		return nil, fmt.Errorf("nausf: resync AUTS length=%d, want 14", len(auts))
	}
	return c.authenticate(ctx, supiOrSuci, servingNetworkName, map[string]any{
		"rand": rand,
		"auts": auts,
	})
}

func (c *Client) authenticate(ctx context.Context, supiOrSuci, servingNetworkName string, resync map[string]any) (*AuthenticationVector, error) {
	payload := map[string]any{
		"supiOrSuci":         supiOrSuci,
		"servingNetworkName": servingNetworkName,
	}
	if resync != nil {
		payload["resynchronizationInfo"] = resync
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("nausf: marshal: %w", err)
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/nausf-auth/v1/ue-authentications", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("nausf: build POST: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.BearerToken != nil {
		if tok, terr := c.cfg.BearerToken(ctx); terr == nil && tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nausf: POST: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, decodeProblemError(resp, "POST")
	}
	var parsed struct {
		AuthType      string `json:"authType"`
		FivegAuthData struct {
			RAND      []byte `json:"rand"`
			AUTN      []byte `json:"autn"`
			HxresStar []byte `json:"hxresStar"`
		} `json:"5gAuthData"`
		UnderscoreLinks map[string]struct {
			Href string `json:"href"`
		} `json:"_links"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("nausf: decode POST response: %w", err)
	}
	if len(parsed.FivegAuthData.RAND) != 16 ||
		len(parsed.FivegAuthData.AUTN) != 16 ||
		len(parsed.FivegAuthData.HxresStar) != 16 {
		return nil, fmt.Errorf("nausf: malformed 5gAuthData (RAND=%d AUTN=%d HXRES*=%d)",
			len(parsed.FivegAuthData.RAND),
			len(parsed.FivegAuthData.AUTN),
			len(parsed.FivegAuthData.HxresStar))
	}
	link, ok := parsed.UnderscoreLinks["5g-aka"]
	if !ok || link.Href == "" {
		return nil, fmt.Errorf("nausf: 5g-aka self-link missing in _links")
	}
	authCtxID := lastPathSegment(stripConfirmationSuffix(link.Href))
	if authCtxID == "" {
		return nil, fmt.Errorf("nausf: cannot extract authCtxId from href %q", link.Href)
	}
	return &AuthenticationVector{
		AuthCtxID: authCtxID,
		RAND:      parsed.FivegAuthData.RAND,
		AUTN:      parsed.FivegAuthData.AUTN,
		HxresStar: parsed.FivegAuthData.HxresStar,
	}, nil
}

func decodeProblemError(resp *http.Response, operation string) error {
	problem := &ProblemError{Operation: operation, StatusCode: resp.StatusCode}
	// TS 29.509 error responses use the TS 29.500 ProblemDetails model.
	// The body is optional, so an absent or malformed body still returns a
	// typed status error; it must never fabricate an application cause.
	var body struct {
		Status *int    `json:"status"`
		Cause  *string `json:"cause"`
		Detail *string `json:"detail"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err == nil {
		if body.Cause != nil {
			problem.Cause = *body.Cause
		}
		if body.Detail != nil {
			problem.Detail = *body.Detail
		}
	}
	return problem
}

// Confirm5GAKA calls PUT /ue-authentications/{authCtxId}/5g-aka-confirmation.
// On success returns the SUPI and KSEAF.
func (c *Client) Confirm5GAKA(ctx context.Context, authCtxID string, resStar []byte) (*AuthResult, error) {
	body, err := json.Marshal(map[string]any{"resStar": resStar})
	if err != nil {
		return nil, fmt.Errorf("nausf: marshal: %w", err)
	}
	path := "/nausf-auth/v1/ue-authentications/" + authCtxID + "/5g-aka-confirmation"
	req, err := c.newRequest(ctx, http.MethodPut, path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("nausf: build PUT: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.BearerToken != nil {
		if tok, terr := c.cfg.BearerToken(ctx); terr == nil && tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nausf: PUT: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nausf: PUT status=%d", resp.StatusCode)
	}
	var parsed struct {
		AuthResult string `json:"authResult"`
		Supi       string `json:"supi"`
		Kseaf      []byte `json:"kseaf"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("nausf: decode PUT response: %w", err)
	}
	if parsed.AuthResult != "AUTHENTICATION_SUCCESS" {
		return nil, fmt.Errorf("nausf: authResult=%q", parsed.AuthResult)
	}
	if len(parsed.Kseaf) != 32 {
		return nil, fmt.Errorf("nausf: KSEAF length=%d, want 32", len(parsed.Kseaf))
	}
	if parsed.Supi == "" {
		return nil, fmt.Errorf("nausf: SUPI missing in confirmation")
	}
	return &AuthResult{SUPI: parsed.Supi, KSEAF: parsed.Kseaf}, nil
}

func lastPathSegment(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 && i+1 < len(s) {
		return s[i+1:]
	}
	return s
}

// stripConfirmationSuffix is needed because the self-link href ends
// with ".../{authCtxId}/5g-aka-confirmation" — we want just the ID.
func stripConfirmationSuffix(href string) string {
	const suffix = "/5g-aka-confirmation"
	if strings.HasSuffix(href, suffix) {
		return href[:len(href)-len(suffix)]
	}
	return href
}
