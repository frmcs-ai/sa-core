// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// This file adds the SMF's outbound Nudm_SDM surface: the Session
// Management Subscription Data fetch (TS 29.503 §5.2.2.2.5,
// GET /nudm-sdm/v2/{supi}/sm-data) the SMF performs at PDU Session
// Establishment (TS 23.502 §4.3.2.2.1 step 4).
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// ErrNoSmData is returned when the UDM has no Session Management
// subscription data for the SUPI.
var ErrNoSmData = errors.New("client/udm: no sm-data for supi")

// SmSubscription is one SessionManagementSubscriptionData entry
// (TS 29.503 §6.1.6.2.9): the per-S-NSSAI DNN configurations. Only
// the fields the SMF consumes are decoded; the document is stored
// opaque in the UDR.
type SmSubscription struct {
	SingleNssai       *common.Snssai       `json:"singleNssai,omitempty"`
	DnnConfigurations map[string]DnnConfig `json:"dnnConfigurations,omitempty"`
}

// DnnConfig is the subset of DnnConfiguration the SMF applies as
// subscribed defaults at establishment.
type DnnConfig struct {
	SessionAmbr *struct {
		Uplink   string `json:"uplink"`
		Downlink string `json:"downlink"`
	} `json:"sessionAmbr,omitempty"`
	FiveGQosProfile *struct {
		FiveQi        int `json:"5qi"`
		PriorityLevel int `json:"priorityLevel,omitempty"`
	} `json:"5gQosProfile,omitempty"`
	// MissionCritical is the mission-critical / priority subscription
	// for this DNN, stored opaque in the UDR (TS 29.505) alongside the
	// standard DnnConfiguration. Absent ⇒ ordinary subscriber, flow
	// byte-identical to the legacy path.
	MissionCritical *MissionCriticalSub `json:"missionCritical,omitempty"`
}

// MissionCriticalSub is the network-side MC/priority subscription:
// the MPS indicator (TS 23.501 §5.16.6 Multimedia Priority Service —
// an MPS subscriber's flows get prioritized ARP so they survive
// congestion) plus the MC service identities the UE is provisioned
// for (TS 23.280 §8), recorded for audit/authorization.
type MissionCriticalSub struct {
	// Mps set ⇒ Multimedia Priority Service subscription.
	Mps bool `json:"mps,omitempty"`
	// McServiceIds are the subscriber's MC service identities (MCPTT
	// ID / MCVideo ID / MCData ID, TS 23.280 §8).
	McServiceIds []string `json:"mcServiceIds,omitempty"`
}

// UDMConfig holds the UDM client's HTTP tunables.
type UDMConfig struct {
	Endpoint        string
	RequestTimeout  time.Duration
	DialTimeout     time.Duration
	IdleConnTimeout time.Duration
	Logger          *slog.Logger

	// NFPool selects a UDM INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil sends every request to Endpoint, which under h2c
	// means one connection to one producer pod for this process's
	// lifetime -- the concentration measured at 8 SMF replicas reached
	// by 3, and a 3-replica UDR fleet at 99.7% on one pod.
	NFPool *nfpool.Pool
}

// Validate the config.
func (c UDMConfig) Validate() error {
	if c.Endpoint == "" && c.NFPool == nil {
		return errors.New("client/udm: Endpoint or NFPool required")
	}
	if c.Endpoint != "" && !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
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

// UDM is the platform-shaped Nudm_SDM client.
type UDM struct {
	cfg    UDMConfig
	logger *slog.Logger

	mu      sync.RWMutex
	httpCli *http.Client
	// sbi owns the pooled+instrumented transport (platform/observability/
	// saturation.NewSBITransport); Pool() exposes its saturation source.
	sbi *saturation.SBITransport
}

// NewUDM constructs an unconnected client.
func NewUDM(cfg UDMConfig) (*UDM, error) {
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

// Start dials the UDM with bounded retry.
func (u *UDM) Start(ctx context.Context) error {
	u.mu.Lock()
	if u.httpCli != nil {
		u.mu.Unlock()
		return errors.New("client/udm: Start called twice")
	}
	// Pooled + instrumented: Go's default transport keeps 2 idle conns
	// per host and SBI is plaintext, so under load every request past
	// those dialled fresh — the AMF→UDSF outage class, found again here
	// when PDU establishment plateaued with the SMF idle (10k-cp rung).
	u.sbi = saturation.NewSBITransport("smf-nudm", saturation.SBITransportConfig{
		DialTimeout: u.cfg.DialTimeout, IdleConnTimeout: u.cfg.IdleConnTimeout,
	})
	u.httpCli = &http.Client{Timeout: u.cfg.RequestTimeout, Transport: nfpool.Balance(u.cfg.NFPool, u.sbi.RoundTripper)}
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
	return nil
}

// Check probes the UDM. Any HTTP response = healthy.
func (u *UDM) Check(ctx context.Context) error {
	u.mu.RLock()
	httpCli := u.httpCli
	u.mu.RUnlock()
	if httpCli == nil {
		return errors.New("client/udm: not started")
	}
	ctx, base, err := nfpool.ResolveBaseURL(ctx, u.cfg.NFPool, u.cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("client/udm: resolve producer: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, base, nil)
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

// GetSmData fetches the Session Management Subscription Data for the
// SUPI (TS 29.503 §5.2.2.2.5). Returns ErrNoSmData on 404.
func (u *UDM) GetSmData(ctx context.Context, supi string) ([]SmSubscription, error) {
	u.mu.RLock()
	httpCli := u.httpCli
	u.mu.RUnlock()
	if httpCli == nil {
		return nil, errors.New("client/udm: not started")
	}
	ctx, base, err := nfpool.ResolveBaseURL(ctx, u.cfg.NFPool, u.cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("client/udm: resolve producer: %w", err)
	}
	endpoint := base +
		"/nudm-sdm/v2/" + url.PathEscape(supi) + "/sm-data"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("client/udm: build GET: %w", err)
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client/udm: GET sm-data: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("client/udm: read sm-data: %w", err)
		}
		var out []SmSubscription
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("client/udm: decode sm-data: %w", err)
		}
		return out, nil
	case http.StatusNotFound:
		return nil, ErrNoSmData
	default:
		return nil, fmt.Errorf("client/udm: GET sm-data: status=%d", resp.StatusCode)
	}
}

// Pool returns the client's connection-pool saturation source, or nil
// before Start. The SMF registers it so a binding label can name this
// SBI path.
func (u *UDM) Pool() *saturation.PoolSource {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.sbi == nil {
		return nil
	}
	return u.sbi.Pool
}
