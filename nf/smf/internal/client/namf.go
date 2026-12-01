// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// ErrAMFNotStarted is returned by operations before Start.
var ErrAMFNotStarted = errors.New("client/namf: not started")

// AMFConfig holds the Namf_Communication client's HTTP tunables.
type AMFConfig struct {
	// Endpoint is the AMF SBI base URL. Resolved by the app —
	// statically or via NRF discovery.
	Endpoint        string
	RequestTimeout  time.Duration
	DialTimeout     time.Duration
	IdleConnTimeout time.Duration
	Logger          *slog.Logger

	// NFPool selects a AMF INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil sends every request to Endpoint, which under h2c
	// means one connection to one producer pod for this process's
	// lifetime -- the concentration measured at 8 SMF replicas reached
	// by 3, and a 3-replica UDR fleet at 99.7% on one pod.
	NFPool *nfpool.Pool
}

// Validate the config.
func (c AMFConfig) Validate() error {
	if c.Endpoint == "" && c.NFPool == nil {
		return errors.New("client/namf: Endpoint or NFPool required")
	}
	if c.Endpoint != "" && !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return fmt.Errorf("client/namf: Endpoint must start with http(s):// (got %q)", c.Endpoint)
	}
	if c.RequestTimeout <= 0 {
		return errors.New("client/namf: RequestTimeout must be > 0")
	}
	return nil
}

// AMF is the SMF-side Namf_Communication client — only the
// N1N2MessageTransfer operation (TS 29.518 §5.2.2.3.1).
type AMF struct {
	cfg    AMFConfig
	logger *slog.Logger

	mu      sync.RWMutex
	httpCli *http.Client
	// sbi owns the pooled+instrumented transport (platform/observability/
	// saturation.NewSBITransport); Pool() exposes its saturation source.
	sbi *saturation.SBITransport
}

// NewAMF constructs an unconnected client.
func NewAMF(cfg AMFConfig) (*AMF, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &AMF{cfg: cfg, logger: logger}, nil
}

// Name implements lifecycle.Component.
func (a *AMF) Name() string { return "namf-client" }

// Start builds the HTTP client. No reachability probe: the AMF is
// the SMF's *consumer* — it necessarily exists before it calls us,
// so failing SMF startup on AMF absence would invert the dependency.
func (a *AMF) Start(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.httpCli != nil {
		return errors.New("client/namf: Start called twice")
	}
	// Pooled + instrumented: Go's default transport keeps 2 idle conns
	// per host and SBI is plaintext, so under load every request past
	// those dialled fresh — the AMF→UDSF outage class, found again here
	// when PDU establishment plateaued with the SMF idle (10k-cp rung).
	a.sbi = saturation.NewSBITransport("smf-namf", saturation.SBITransportConfig{
		DialTimeout: a.cfg.DialTimeout, IdleConnTimeout: a.cfg.IdleConnTimeout,
	})
	a.httpCli = &http.Client{Timeout: a.cfg.RequestTimeout, Transport: nfpool.Balance(a.cfg.NFPool, a.sbi.RoundTripper)}
	return nil
}

// Stop closes idle conns.
func (a *AMF) Stop(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.httpCli == nil {
		return nil
	}
	// The saturation wrapper is not an *http.Transport — close via the
	// retained real one, or idle conns silently outlive Stop.
	if a.sbi != nil {
		a.sbi.CloseIdleConnections()
	}
	a.httpCli = nil
	return nil
}

// TransferN1N2 pushes an N1 SM message and/or N2 SM information for
// (supi, pduSessionId) to the AMF (TS 29.518 §5.2.2.3.1). n1 is the
// plain 5GSM NAS PDU; n2 is the NGAP transfer IE (APER);
// n2Type names it per TS 29.502 §6.1.6.3.12.
func (a *AMF) TransferN1N2(ctx context.Context, supi string, pduSessionID int, n1, n2 []byte, n2Type gen.NgapIeType, snssai *common.Snssai) error {
	a.mu.RLock()
	httpCli := a.httpCli
	a.mu.RUnlock()
	if httpCli == nil {
		return ErrAMFNotStarted
	}

	psi := common.PduSessionId(pduSessionID)
	reqData := gen.N1N2MessageTransferReqData{PduSessionId: &psi}
	var parts []sbi.BinaryPart
	if len(n1) > 0 {
		reqData.N1MessageContainer = &gen.N1MessageContainer{
			N1MessageClass:   gen.N1MessageClassSM,
			N1MessageContent: common.RefToBinaryData{ContentId: "n1Msg"},
		}
		parts = append(parts, sbi.BinaryPart{
			ContentID: "n1Msg", ContentType: sbi.ContentType5GNAS, Body: n1,
		})
	}
	if len(n2) > 0 {
		nit := n2Type
		reqData.N2InfoContainer = &gen.N2InfoContainer{
			N2InformationClass: gen.N2InformationClassSM,
			SmInfo: &gen.N2SmInformation{
				PduSessionId: psi,
				SNssai:       snssai,
				N2InfoContent: &gen.N2InfoContent{
					NgapIeType: &nit,
					NgapData:   common.RefToBinaryData{ContentId: "n2Info"},
				},
			},
		}
		parts = append(parts, sbi.BinaryPart{
			ContentID: "n2Info", ContentType: sbi.ContentTypeNGAP, Body: n2,
		})
	}

	jsonBody, err := json.Marshal(reqData)
	if err != nil {
		return fmt.Errorf("client/namf: encode req data: %w", err)
	}
	ct, body, err := sbi.BuildRelated(jsonBody, parts)
	if err != nil {
		return fmt.Errorf("client/namf: build multipart: %w", err)
	}

	ctx, base, err := nfpool.ResolveBaseURL(ctx, a.cfg.NFPool, a.cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("client/namf: resolve producer: %w", err)
	}
	url := base +
		"/namf-comm/v1/ue-contexts/" + supi + "/n1-n2-messages"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("client/namf: build request: %w", err)
	}
	req.Header.Set("Content-Type", ct)
	resp, err := httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("client/namf: POST n1-n2-messages: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("client/namf: POST n1-n2-messages: unexpected status %d", resp.StatusCode)
	}
	var rsp gen.N1N2MessageTransferRspData
	if err := json.NewDecoder(resp.Body).Decode(&rsp); err != nil {
		return fmt.Errorf("client/namf: decode response: %w", err)
	}
	if rsp.Cause != gen.N1N2TRANSFERINITIATED && rsp.Cause != gen.ATTEMPTINGTOREACHUE {
		return fmt.Errorf("client/namf: transfer not initiated: cause %s", rsp.Cause)
	}
	return nil
}

// Pool returns the client's connection-pool saturation source, or nil
// before Start. The SMF registers it so a binding label can name this
// SBI path.
func (a *AMF) Pool() *saturation.PoolSource {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.sbi == nil {
		return nil
	}
	return a.sbi.Pool
}
