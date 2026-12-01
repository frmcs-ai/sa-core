// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// OAuth2 for the SBI (Phase 4 hardening) — the TS 29.510 §6.3
// Nnrf_AccessToken model with the TS 33.501 §13.4.1 shape:
//
//	consumer NF ──POST /oauth2/token (client_credentials)──► NRF
//	NRF mints an HMAC-SHA256 JWT (iss=NRF, sub=consumer nfInstanceId,
//	aud=target NF type, scope, exp) signed with the shared SBI secret
//	consumer NF ──Authorization: Bearer <jwt>──► producer NF
//	producer verifies signature + audience + expiry.
//
// The JWT is hand-rolled (crypto/hmac + encoding/json) — no external
// dependency; the token shape stays interoperable with any RFC 7519
// verifier given the shared secret.
package nrfreg

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// TokenClaims is the TS 29.510 §6.3.5.2.4 AccessTokenClaims subset
// this core uses.
type TokenClaims struct {
	Iss   string `json:"iss"`             // NRF instance id
	Sub   string `json:"sub"`             // consumer nfInstanceId
	Aud   string `json:"aud"`             // target NF TYPE ("AUSF", ...)
	Scope string `json:"scope,omitempty"` // requested service names
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// MintToken signs an HMAC-SHA256 JWT over the claims.
func MintToken(secret []byte, c TokenClaims) (string, error) {
	head := b64([]byte(`{"alg":"HS256","typ":"JWT"}`))
	body, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("oauth2: marshal claims: %w", err)
	}
	signing := head + "." + b64(body)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signing))
	return signing + "." + b64(mac.Sum(nil)), nil
}

// VerifyToken checks signature, expiry and audience. Returns the
// claims on success.
func VerifyToken(secret []byte, token, wantAud string) (*TokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("oauth2: malformed token")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	want := b64(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(parts[2])) {
		return nil, fmt.Errorf("oauth2: bad signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("oauth2: bad payload encoding")
	}
	var c TokenClaims
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("oauth2: bad claims: %w", err)
	}
	if time.Now().Unix() >= c.Exp {
		return nil, fmt.Errorf("oauth2: token expired")
	}
	if wantAud != "" && c.Aud != wantAud {
		return nil, fmt.Errorf("oauth2: audience %q != %q", c.Aud, wantAud)
	}
	return &c, nil
}

// RequireOAuth2 is producer-side chi middleware: every request must
// carry `Authorization: Bearer <jwt>` verifying against the shared
// secret with this NF's type as the audience. 401 otherwise.
func RequireOAuth2(secret []byte, nfType string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") {
				w.Header().Set("WWW-Authenticate", `Bearer realm="sbi"`)
				http.Error(w, `{"title":"unauthorized","detail":"missing bearer token"}`, http.StatusUnauthorized)
				return
			}
			if _, err := VerifyToken(secret, strings.TrimPrefix(auth, "Bearer "), nfType); err != nil {
				http.Error(w, `{"title":"unauthorized","detail":"`+err.Error()+`"}`, http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// TokenSource fetches + caches access tokens from the NRF for a
// consumer NF. Tokens are refreshed 60 s before expiry.
type TokenSource struct {
	http         *http.Client
	endpoint     string // NRF base URL
	nfInstanceID uuid.UUID
	nfType       string // consumer NF type

	mu    sync.Mutex
	cache map[string]cachedToken // key = targetNfType
}

type cachedToken struct {
	token string
	exp   time.Time
}

// NewTokenSource builds a TokenSource against the NRF.
func NewTokenSource(nrfEndpoint string, nfInstanceID uuid.UUID, nfType string) *TokenSource {
	return &TokenSource{
		http:         &http.Client{Timeout: config.OperatorDuration("NRF_OAUTH_REQUEST_TIMEOUT")},
		endpoint:     strings.TrimRight(nrfEndpoint, "/"),
		nfInstanceID: nfInstanceID,
		nfType:       nfType,
		cache:        map[string]cachedToken{},
	}
}

// Token returns a bearer token for the target NF type, cached until
// shortly before expiry.
func (ts *TokenSource) Token(ctx context.Context, targetNfType string) (string, error) {
	ts.mu.Lock()
	if c, ok := ts.cache[targetNfType]; ok && time.Now().Before(c.exp.Add(-config.OperatorDuration("NRF_OAUTH_REFRESH_SKEW"))) {
		ts.mu.Unlock()
		return c.token, nil
	}
	ts.mu.Unlock()

	form := url.Values{
		"grant_type":   {"client_credentials"},
		"nfInstanceId": {ts.nfInstanceID.String()},
		"nfType":       {ts.nfType},
		"targetNfType": {targetNfType},
		"scope":        {"n" + strings.ToLower(targetNfType)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.endpoint+"/oauth2/token", bytes.NewBufferString(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("oauth2: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := ts.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("oauth2: token request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		buf := make([]byte, 256)
		n, _ := resp.Body.Read(buf)
		return "", fmt.Errorf("oauth2: token status=%d body=%s", resp.StatusCode, string(buf[:n]))
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("oauth2: decode: %w", err)
	}
	ts.mu.Lock()
	ts.cache[targetNfType] = cachedToken{
		token: parsed.AccessToken,
		exp:   time.Now().Add(time.Duration(parsed.ExpiresIn) * time.Second),
	}
	ts.mu.Unlock()
	return parsed.AccessToken, nil
}
