// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package client wraps the generated Nudm_UEAU client into the narrow
// surface AUSF needs: GenerateAuthData (POST) and ConfirmAuth (POST).
package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_ueau"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// ErrNotFound is returned by GenerateAuthData on a 403/404 (no
// subscription in UDR or otherwise denied).
var ErrNotFound = errors.New("client/udm: subscription not found")

// ErrNotImplemented is returned when UDM signals 501 — e.g. EAP-AKA'
// in Phase-1 or HSS-side AV generation.
var ErrNotImplemented = errors.New("client/udm: 501 from UDM")

// ErrNotStarted is returned by operations before Start.
var ErrNotStarted = errors.New("client/udm: not started")

// Config holds the UDM client's HTTP tunables.
type Config struct {
	Endpoint        string
	RequestTimeout  time.Duration
	DialTimeout     time.Duration
	IdleConnTimeout time.Duration
	Logger          *slog.Logger // optional; defaults to slog.Default()

	// NFPool selects a UDM INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil sends every request to Endpoint, which under h2c
	// means one connection to one producer pod for this process's
	// lifetime -- the concentration measured at 8 SMF replicas reached
	// by 3, and a 3-replica UDR fleet at 99.7% on one pod.
	NFPool *nfpool.Pool
}

// Validate the config.
func (c Config) Validate() error {
	if c.Endpoint == "" {
		return errors.New("client/udm: Endpoint required")
	}
	if !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return fmt.Errorf("client/udm: Endpoint must start with http(s):// (got %q)", c.Endpoint)
	}
	if c.RequestTimeout <= 0 {
		return errors.New("client/udm: RequestTimeout must be > 0")
	}
	if c.DialTimeout <= 0 {
		return errors.New("client/udm: DialTimeout must be > 0")
	}
	return nil
}

// UDM is the platform-shaped Nudm_UEAU client.
type UDM struct {
	cfg    Config
	logger *slog.Logger

	mu      sync.RWMutex
	httpCli *http.Client
	sbi     *saturation.SBITransport
	inner   *gen.ClientWithResponses
}

// New constructs an unconnected client.
func New(cfg Config) (*UDM, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &UDM{cfg: cfg, logger: logger}, nil
}

// Name implements lifecycle.Component.
func (u *UDM) Name() string { return "udm-client" }

// Start dials the UDM via a HEAD probe. The probe retries with
// bounded backoff (default 2s × 30 = 60s) so a UDM pod that's still
// starting doesn't take the AUSF down with it.
func (u *UDM) Start(ctx context.Context) error {
	u.mu.Lock()
	if u.inner != nil {
		u.mu.Unlock()
		return errors.New("client/udm: Start called twice")
	}
	// Pooled + instrumented: Go's default transport keeps 2 idle conns
	// per host on plaintext SBI — the AMF→UDSF outage class.
	u.sbi = saturation.NewSBITransport("ausf-nudm", saturation.SBITransportConfig{
		DialTimeout: u.cfg.DialTimeout, IdleConnTimeout: u.cfg.IdleConnTimeout,
	})
	httpCli := &http.Client{Timeout: u.cfg.RequestTimeout, Transport: nfpool.Balance(u.cfg.NFPool, u.sbi.RoundTripper)}
	server := strings.TrimRight(u.cfg.Endpoint, "/")
	inner, err := gen.NewClientWithResponses(server, gen.WithHTTPClient(httpCli))
	if err != nil {
		u.mu.Unlock()
		return fmt.Errorf("client/udm: build gen client: %w", err)
	}
	u.httpCli = httpCli
	u.inner = inner
	u.mu.Unlock()
	return startup.RetryStart(ctx, "udm-client", u.Check,
		config.OperatorDuration("SBI_CLIENT_START_RETRY_INTERVAL"),
		config.OperatorDuration("SBI_CLIENT_START_RETRY_TIMEOUT"), u.logger)
}

// Stop closes idle conns.
func (u *UDM) Stop(_ context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.httpCli == nil {
		return nil
	}
	// The saturation wrapper is not an *http.Transport — close via the
	// retained real one, or idle conns silently outlive Stop.
	if u.sbi != nil {
		u.sbi.CloseIdleConnections()
	}
	u.httpCli = nil
	u.inner = nil
	return nil
}

// Check probes the UDM. Any HTTP response = healthy.
func (u *UDM) Check(ctx context.Context) error {
	u.mu.RLock()
	httpCli := u.httpCli
	u.mu.RUnlock()
	if httpCli == nil {
		return ErrNotStarted
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.cfg.Endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("client/udm: probe: %w", err)
	}
	_ = resp.Body.Close()
	return nil
}

// AV mirrors the UDM AuthenticationInfoResult fields the AUSF needs.
type AV struct {
	AvType   string // "5G_HE_AKA" | "EAP_AKA_PRIME"
	RAND     []byte // 16 bytes
	AUTN     []byte // 16 bytes
	XresStar []byte // 16 bytes (5G-AKA)
	KAUSF    []byte // 32 bytes (5G-AKA)
	// EAP-AKA' transformed-AV fields (TS 33.501 Annex F).
	CKPrime []byte // 16 bytes
	IKPrime []byte // 16 bytes
	XRES    []byte // AKA RES
	Supi    string // canonicalised SUPI form
}

// GenerateAuthData calls Nudm_UEAU GenerateAuthData (TS 29.503
// §5.4.2.2.2). Returns the AV for the AUSF to challenge the UE with.
// ResyncInfo carries the UE's re-synchronisation token (TS 33.102
// §6.3.5) the AUSF forwards to the UDM on a sync failure.
type ResyncInfo struct {
	RAND []byte
	AUTS []byte
}

func (u *UDM) GenerateAuthData(ctx context.Context, supiOrSuci, snName string, resync *ResyncInfo) (AV, error) {
	inner, err := u.getInner()
	if err != nil {
		return AV{}, err
	}
	body := gen.AuthenticationInfoRequest{ServingNetworkName: snName}
	if resync != nil {
		body.ResynchronizationInfo = &gen.ResynchronizationInfo{Rand: resync.RAND, Auts: resync.AUTS}
	}
	resp, err := inner.GenerateAuthDataWithResponse(ctx, supiOrSuci, body)
	if err != nil {
		return AV{}, fmt.Errorf("client/udm: POST GenerateAuthData: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK:
		if resp.JSON200 == nil {
			return AV{}, fmt.Errorf("client/udm: empty 200 body")
		}
		r := resp.JSON200
		if r.AuthenticationVector == nil {
			return AV{}, fmt.Errorf("client/udm: 200 response missing AV")
		}
		out := AV{
			AvType: string(r.AuthenticationVector.AvType),
			RAND:   append([]byte(nil), r.AuthenticationVector.Rand...),
			AUTN:   append([]byte(nil), r.AuthenticationVector.Autn...),
		}
		if r.AuthenticationVector.XresStar != nil {
			out.XresStar = append([]byte(nil), *r.AuthenticationVector.XresStar...)
		}
		if r.AuthenticationVector.Kausf != nil {
			out.KAUSF = append([]byte(nil), *r.AuthenticationVector.Kausf...)
		}
		if r.AuthenticationVector.CkPrime != nil {
			out.CKPrime = append([]byte(nil), *r.AuthenticationVector.CkPrime...)
		}
		if r.AuthenticationVector.IkPrime != nil {
			out.IKPrime = append([]byte(nil), *r.AuthenticationVector.IkPrime...)
		}
		if r.AuthenticationVector.Xres != nil {
			out.XRES = append([]byte(nil), *r.AuthenticationVector.Xres...)
		}
		if r.Supi != nil {
			out.Supi = string(*r.Supi)
		}
		return out, nil
	case http.StatusForbidden, http.StatusNotFound:
		return AV{}, ErrNotFound
	case http.StatusNotImplemented:
		return AV{}, ErrNotImplemented
	default:
		return AV{}, fmt.Errorf("client/udm: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
}

// ConfirmAuth POSTs the AuthEvent to UDM (TS 29.503 §5.4.2.3.2).
// ausfInstanceId is the AUSF's NF instance UUID — required by the
// AuthEvent schema. Returns nil on 200/201; errors otherwise.
func (u *UDM) ConfirmAuth(ctx context.Context, supi, snName string, ausfInstanceId uuid.UUID, success bool) error {
	inner, err := u.getInner()
	if err != nil {
		return err
	}
	body := gen.AuthEvent{
		AuthType:           gen.AuthTypeN5GAKA,
		Success:            success,
		ServingNetworkName: snName,
		TimeStamp:          time.Now().UTC(),
		NfInstanceId:       ausfInstanceId,
	}
	resp, err := inner.ConfirmAuthWithResponse(ctx, supi, body)
	if err != nil {
		return fmt.Errorf("client/udm: POST ConfirmAuth: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK, http.StatusCreated:
		return nil
	default:
		return fmt.Errorf("client/udm: ConfirmAuth: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
}

func (u *UDM) getInner() (*gen.ClientWithResponses, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.inner == nil {
		return nil, ErrNotStarted
	}
	return u.inner, nil
}

// Pool returns the client's connection-pool saturation source, or nil
// before Start.
func (u *UDM) Pool() *saturation.PoolSource {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.sbi == nil {
		return nil
	}
	return u.sbi.Pool
}
