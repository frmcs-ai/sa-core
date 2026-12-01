// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package client wraps the generated Nudr_DataRepository client and
// exposes the narrow surface the UDM cares about: read an
// AuthenticationSubscription, write a new SQN floor. Anything else
// is a Phase-2 concern.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	nnrf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// ErrNotFound is returned by Get when the UDR answers 404.
var ErrNotFound = errors.New("client/udr: subscription not found")

// ErrNotStarted is returned by methods before Start has run.
var ErrNotStarted = errors.New("client/udr: not started")

// Config holds the UDR client's HTTP tunables.
type Config struct {
	Endpoint        string        // e.g. "http://udr.svc:8080" (no path)
	ServingPLMN     string        // servingPlmnId for PLMN-scoped subscription resources
	RequestTimeout  time.Duration // total request budget
	DialTimeout     time.Duration // TCP connect
	IdleConnTimeout time.Duration // keep-alive
	Logger          *slog.Logger  // optional; defaults to slog.Default()

	// NFPool selects a UDR INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil sends everything to Endpoint.
	//
	// This path was the WORST measured case of the concentration, and
	// it shows why the defect cascades: the UDM is the UDR's only
	// consumer, and the UDM was itself down to one working pod, so one
	// connection reached one UDR pod and a 3-replica UDR fleet ran at
	// 99.7% on a single replica (790 CPU-seconds against 1 and 1).
	// Fixing the UDM's own fan-in is necessary but not sufficient --
	// each hop has to select for itself.
	NFPool *nfpool.Pool
}

// Validate the config.
func (c Config) Validate() error {
	if c.Endpoint == "" {
		return errors.New("client/udr: Endpoint required")
	}
	if !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return fmt.Errorf("client/udr: Endpoint must start with http(s):// (got %q)", c.Endpoint)
	}
	// TS 29.505 uses servingPlmnId as a path key for AM, SMF-selection
	// and SM subscription data. It is operator input, never inferred from
	// a test identity or a source-code default.
	if matched, _ := regexp.MatchString(`^[0-9]{5,6}$`, c.ServingPLMN); !matched {
		return errors.New("client/udr: ServingPLMN must be a five- or six-digit PLMN")
	}
	if c.RequestTimeout <= 0 {
		return errors.New("client/udr: RequestTimeout must be > 0")
	}
	if c.DialTimeout <= 0 {
		return errors.New("client/udr: DialTimeout must be > 0")
	}
	return nil
}

// UDR is the platform-shaped client. lifecycle.Component compatible.
type UDR struct {
	cfg    Config
	logger *slog.Logger

	mu      sync.RWMutex
	httpCli *http.Client
	sbi     *saturation.SBITransport
	inner   *gen.ClientWithResponses
}

// New builds an unconnected client.
func New(cfg Config) (*UDR, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &UDR{cfg: cfg, logger: logger}, nil
}

// Name implements lifecycle.Component.
func (u *UDR) Name() string { return "udr-client" }

// Start dials the UDR (HEAD probe) and stashes the
// gen.ClientWithResponses. The probe retries with bounded backoff
// (default 2s × 30 = 60s) so a UDR pod that's still running its
// Postgres migrations doesn't take the UDM down with it.
func (u *UDR) Start(ctx context.Context) error {
	u.mu.Lock()
	if u.inner != nil {
		u.mu.Unlock()
		return errors.New("client/udr: Start called twice")
	}
	// Pooled + instrumented: Go's default transport keeps 2 idle conns
	// per host on plaintext SBI — the AMF→UDSF outage class.
	u.sbi = saturation.NewSBITransport("udm-nudr", saturation.SBITransportConfig{
		DialTimeout: u.cfg.DialTimeout, IdleConnTimeout: u.cfg.IdleConnTimeout,
	})
	httpCli := &http.Client{
		Timeout:   u.cfg.RequestTimeout,
		Transport: nfpool.Balance(u.cfg.NFPool, u.sbi.RoundTripper),
	}
	server := strings.TrimRight(u.cfg.Endpoint, "/")
	inner, err := gen.NewClientWithResponses(server, gen.WithHTTPClient(httpCli))
	if err != nil {
		u.mu.Unlock()
		return fmt.Errorf("client/udr: build gen client: %w", err)
	}
	u.httpCli = httpCli
	u.inner = inner
	u.mu.Unlock()
	return startup.RetryStart(ctx, "udr-client", u.Check,
		config.OperatorDuration("SBI_CLIENT_START_RETRY_INTERVAL"),
		config.OperatorDuration("SBI_CLIENT_START_RETRY_TIMEOUT"), u.logger)
}

// Stop closes idle conns.
func (u *UDR) Stop(_ context.Context) error {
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

// Check probes the UDR base URL. Any HTTP response counts as healthy.
func (u *UDR) Check(ctx context.Context) error {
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
		return fmt.Errorf("client/udr: probe: %w", err)
	}
	_ = resp.Body.Close()
	return nil
}

// AuthSub mirrors the wire AuthenticationSubscription minimally — just
// the fields UDM needs to mint an AV.
type AuthSub struct {
	AuthenticationMethod          string // "5G_AKA" | "EAP_AKA_PRIME" | "EAP_TLS"
	EncPermanentKey               string // hex K (Phase-1: encryption is a no-op)
	EncOpcKey                     string // hex OPc
	AuthenticationManagementField string // hex AMF (16 bits)
	AlgorithmId                   string // Milenage variant id
	SqnHex                        string // 48-bit SQN floor as hex
	VectorGenerationInHss         bool
}

// GetAuthSubscription pulls the subscription for the SUPI.
func (u *UDR) GetAuthSubscription(ctx context.Context, supi string) (AuthSub, error) {
	inner, err := u.getInner()
	if err != nil {
		return AuthSub{}, err
	}
	resp, err := inner.QueryAuthSubsDataWithResponse(ctx, supi)
	if err != nil {
		return AuthSub{}, fmt.Errorf("client/udr: query %s: %w", supi, err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK:
		if resp.JSON200 == nil {
			return AuthSub{}, fmt.Errorf("client/udr: empty 200 body")
		}
		return fromGen(*resp.JSON200), nil
	case http.StatusNotFound:
		return AuthSub{}, ErrNotFound
	default:
		return AuthSub{}, fmt.Errorf("client/udr: unexpected status %d", resp.HTTPResponse.StatusCode)
	}
}

// GetAmData reads the Access and Mobility Subscription Data for the
// SUPI from the UDR (Nudr QueryAmData) and returns the raw JSON body —
// the UDM's SDM service forwards it verbatim. Returns ErrNotFound when
// the subscriber has no provisioned AM data.
func (u *UDR) GetAmData(ctx context.Context, supi string) ([]byte, error) {
	inner, err := u.getInner()
	if err != nil {
		return nil, err
	}
	resp, err := inner.QueryAmDataWithResponse(ctx, supi, u.cfg.ServingPLMN)
	if err != nil {
		return nil, fmt.Errorf("client/udr: query am-data %s: %w", supi, err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("client/udr: am-data %s: unexpected status %d", supi, resp.HTTPResponse.StatusCode)
	}
}

// GetSmfSelData reads the SMF Selection Subscription Data for the SUPI
// from the UDR (Nudr QuerySmfSelData) and returns the raw JSON body for
// the UDM's SDM service to forward. Returns ErrNotFound when absent.
func (u *UDR) GetSmfSelData(ctx context.Context, supi string) ([]byte, error) {
	inner, err := u.getInner()
	if err != nil {
		return nil, err
	}
	resp, err := inner.QuerySmfSelDataWithResponse(ctx, supi, u.cfg.ServingPLMN)
	if err != nil {
		return nil, fmt.Errorf("client/udr: query smf-sel %s: %w", supi, err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("client/udr: smf-sel %s: unexpected status %d", supi, resp.HTTPResponse.StatusCode)
	}
}

// GetSmData reads the Session Management Subscription Data for the SUPI
// from the UDR (Nudr QuerySmData) and returns the raw JSON for the
// UDM's SDM service to forward. Returns ErrNotFound when absent.
func (u *UDR) GetSmData(ctx context.Context, supi string) ([]byte, error) {
	inner, err := u.getInner()
	if err != nil {
		return nil, err
	}
	resp, err := inner.QuerySmDataWithResponse(ctx, supi, u.cfg.ServingPLMN)
	if err != nil {
		return nil, fmt.Errorf("client/udr: query sm-data %s: %w", supi, err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("client/udr: sm-data %s: unexpected status %d", supi, resp.HTTPResponse.StatusCode)
	}
}

// GetAmfContext reads the stored AMF (3GPP access) registration
// context for the SUPI from the UDR. Returns the raw JSON, or
// ErrNotFound when no AMF currently serves the UE.
func (u *UDR) GetAmfContext(ctx context.Context, supi string) ([]byte, error) {
	inner, err := u.getInner()
	if err != nil {
		return nil, err
	}
	resp, err := inner.QueryAmfContext3gppWithResponse(ctx, supi)
	if err != nil {
		return nil, fmt.Errorf("client/udr: query amf-context %s: %w", supi, err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("client/udr: amf-context %s: unexpected status %d", supi, resp.HTTPResponse.StatusCode)
	}
}

// PutAmfContext stores (upserts) the AMF registration context (raw
// JSON) for the SUPI in the UDR.
func (u *UDR) PutAmfContext(ctx context.Context, supi string, raw []byte) error {
	inner, err := u.getInner()
	if err != nil {
		return err
	}
	resp, err := inner.CreateAmfContext3gppWithBodyWithResponse(ctx, supi, "application/json", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("client/udr: put amf-context %s: %w", supi, err)
	}
	if resp.HTTPResponse.StatusCode != http.StatusNoContent {
		return fmt.Errorf("client/udr: put amf-context %s: unexpected status %d", supi, resp.HTTPResponse.StatusCode)
	}
	return nil
}

// DeleteAmfContext removes the AMF registration context for the SUPI.
func (u *UDR) DeleteAmfContext(ctx context.Context, supi string) error {
	inner, err := u.getInner()
	if err != nil {
		return err
	}
	resp, err := inner.DeleteAmfContext3gppWithResponse(ctx, supi)
	if err != nil {
		return fmt.Errorf("client/udr: delete amf-context %s: %w", supi, err)
	}
	if resp.HTTPResponse.StatusCode != http.StatusNoContent {
		return fmt.Errorf("client/udr: delete amf-context %s: unexpected status %d", supi, resp.HTTPResponse.StatusCode)
	}
	return nil
}

// smsfContextKeyPrefix namespaces SMSF (3GPP access) registrations
// inside the UDR's amf-context resource. The UDR's Nudr surface only
// exposes .../context-data/amf-3gpp-access this cycle (TS 29.505
// §5.2.10) and treats the body as opaque JSON keyed by the ueId string,
// so the UDM stores SmsfRegistration records under a prefixed key
// rather than growing the UDR's SBI. Honesty note: the spec-shaped
// .../context-data/smsf-3gpp-access resource is an SBI-boundary item —
// when the UDR grows it, these three methods change and nothing else.
const smsfContextKeyPrefix = "smsf-3gpp!"

// GetSmsfContext reads the stored SMSF (3GPP access) registration for
// the SUPI. Returns the raw JSON, or ErrNotFound when no SMSF is
// registered for the UE.
func (u *UDR) GetSmsfContext(ctx context.Context, supi string) ([]byte, error) {
	return u.GetAmfContext(ctx, smsfContextKeyPrefix+supi)
}

// PutSmsfContext stores (upserts) the SMSF registration (raw JSON) for
// the SUPI.
func (u *UDR) PutSmsfContext(ctx context.Context, supi string, raw []byte) error {
	return u.PutAmfContext(ctx, smsfContextKeyPrefix+supi, raw)
}

// DeleteSmsfContext removes the SMSF registration for the SUPI.
// Idempotent.
func (u *UDR) DeleteSmsfContext(ctx context.Context, supi string) error {
	return u.DeleteAmfContext(ctx, smsfContextKeyPrefix+supi)
}

// authEventKeyPrefix namespaces UE authentication events (Nudm_UEAU
// auth-events resource, TS 29.503 §6.3.3.3) inside the UDR's
// amf-context resource — the same opaque-JSON keying precedent as
// smsfContextKeyPrefix. Honesty note: the spec-shaped Nudr
// .../authentication-data/authentication-status resource is an
// SBI-boundary item — when the UDR grows it, these two methods change
// and nothing else.
const authEventKeyPrefix = "auth-event!"

// PutAuthEvent upserts the stored authentication result of the SUPI
// for one serving network. The stored record is a JSON object keyed by
// servingNetworkName — "there shall be only one individual AuthEvent
// per UE per Serving Network" (TS 29.503 §5.4.2.3.2), so a re-confirm
// for the same serving network replaces the prior event.
func (u *UDR) PutAuthEvent(ctx context.Context, supi, servingNetworkName string, rawEvent []byte) error {
	events := map[string]json.RawMessage{}
	if raw, err := u.GetAmfContext(ctx, authEventKeyPrefix+supi); err == nil {
		if uErr := json.Unmarshal(raw, &events); uErr != nil {
			// Undecodable prior record: start a fresh audit map rather
			// than losing the new event.
			events = map[string]json.RawMessage{}
		}
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	events[servingNetworkName] = json.RawMessage(rawEvent)
	body, err := json.Marshal(events)
	if err != nil {
		return fmt.Errorf("client/udr: encode auth-events: %w", err)
	}
	return u.PutAmfContext(ctx, authEventKeyPrefix+supi, body)
}

// GetAuthEvents reads back the SUPI's stored authentication results:
// a JSON object mapping servingNetworkName → AuthEvent. Returns
// ErrNotFound when no authentication has been confirmed for the UE.
func (u *UDR) GetAuthEvents(ctx context.Context, supi string) ([]byte, error) {
	return u.GetAmfContext(ctx, authEventKeyPrefix+supi)
}

// PutSQN PATCHes the persisted SQN floor for the SUPI. The UDR
// applies the JSON-Patch "replace" op on /sequenceNumber/sqn.
func (u *UDR) PutSQN(ctx context.Context, supi, sqnHex string) error {
	inner, err := u.getInner()
	if err != nil {
		return err
	}
	patches := []nnrf.PatchItem{
		{Op: "replace", Path: "/sequenceNumber/sqn", Value: sqnHex},
	}
	body, err := json.Marshal(patches)
	if err != nil {
		return fmt.Errorf("client/udr: encode patches: %w", err)
	}
	resp, err := inner.ModifyAuthenticationWithBodyWithResponse(ctx, supi, "application/json-patch+json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("client/udr: patch %s: %w", supi, err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		return ErrNotFound
	default:
		return fmt.Errorf("client/udr: patch %s: unexpected status %d", supi, resp.HTTPResponse.StatusCode)
	}
}

// --- internals ---

func (u *UDR) getInner() (*gen.ClientWithResponses, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.inner == nil {
		return nil, ErrNotStarted
	}
	return u.inner, nil
}

func fromGen(g gen.AuthenticationSubscription) AuthSub {
	out := AuthSub{
		AuthenticationMethod: string(g.AuthenticationMethod),
	}
	if g.EncPermanentKey != nil {
		out.EncPermanentKey = *g.EncPermanentKey
	}
	if g.EncOpcKey != nil {
		out.EncOpcKey = *g.EncOpcKey
	}
	if g.AuthenticationManagementField != nil {
		out.AuthenticationManagementField = *g.AuthenticationManagementField
	}
	if g.AlgorithmId != nil {
		out.AlgorithmId = *g.AlgorithmId
	}
	if g.VectorGenerationInHss != nil {
		out.VectorGenerationInHss = *g.VectorGenerationInHss
	}
	if g.SequenceNumber != nil && g.SequenceNumber.Sqn != nil {
		out.SqnHex = *g.SequenceNumber.Sqn
	}
	return out
}

// Pool returns the client's connection-pool saturation source, or nil
// before Start.
func (u *UDR) Pool() *saturation.PoolSource {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.sbi == nil {
		return nil
	}
	return u.sbi.Pool
}
