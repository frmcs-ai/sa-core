// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nrfreg

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	platformconfig "github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// Registrar is the lifecycle.Component that registers the AMF's
// NFProfile with the NRF on Start, sends periodic heartbeats while
// running, and DELETEs the profile on Stop.
//
// The heartbeat loop is intentionally a plain goroutine (not the
// persistent scheduler): heartbeats are pod-local. If the pod dies
// the heartbeat stops, the NRF's profile ages out, and a peer pod
// picks up traffic — exactly the stateless model.
type Registrar struct {
	client   *Client
	profile  *Profile
	interval time.Duration
	logger   *slog.Logger

	mu       sync.Mutex
	starting bool // Start has begun (guards double-Start)
	started  bool // Register succeeded, heartbeat loop running
	stopped  bool
	stopCh   chan struct{}
	doneCh   chan struct{}
}

// RegistrarConfig wires a Registrar.
type RegistrarConfig struct {
	Client   *Client
	Profile  *Profile
	Interval time.Duration // zero = 0.6 * the mandatory HeartBeatTimer
	Logger   *slog.Logger
}

// QuickRegistrar is a one-call wiring shortcut for NF apps that only
// need to self-register. Returns (nil, nil) if nrfEndpoint is empty
// — the opt-in / "no NRF wired" path callers use so their existing
// no-NRF tests keep passing without modification. When registration is
// enabled, deployment-owned heartbeat, relative capacity and FQDN values are
// mandatory. NFStatus=REGISTERED is the protocol state being requested, not
// operator policy.
func QuickRegistrar(nrfEndpoint string, nfInstanceID uuid.UUID, nfType, advertisedFQDN string, services []Service, logger *slog.Logger) (*Registrar, error) {
	if nrfEndpoint == "" {
		return nil, nil
	}
	heartbeat, err := platformconfig.Int("NRF_REG_HEARTBEAT_SECONDS", 0)
	if err != nil {
		return nil, err
	}
	if heartbeat <= 0 {
		return nil, errors.New("nrfreg: NRF_REG_HEARTBEAT_SECONDS must be configured as a positive integer")
	}
	capacity, err := platformconfig.Int("NRF_REG_CAPACITY", 0)
	if err != nil {
		return nil, err
	}
	if capacity < 0 || capacity > 65535 {
		return nil, errors.New("nrfreg: NRF_REG_CAPACITY must be configured in 0..65535")
	}
	advertisedFQDN = strings.TrimSpace(advertisedFQDN)
	if advertisedFQDN == "" {
		return nil, errors.New("nrfreg: an explicit advertised FQDN is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	cli, err := New(Config{Endpoint: nrfEndpoint, RequestTimeout: platformconfig.OperatorDuration("NRF_CLIENT_REQUEST_TIMEOUT")})
	if err != nil {
		return nil, err
	}
	fqdn := advertisedFQDN
	profile := &Profile{
		NfInstanceId:   nfInstanceID,
		NfType:         nfType,
		NfStatus:       "REGISTERED",
		HeartBeatTimer: &heartbeat,
		Capacity:       &capacity,
		Fqdn:           &fqdn,
	}
	if len(services) > 0 {
		s := append([]Service(nil), services...)
		profile.NfServices = &s
	}
	return NewRegistrar(RegistrarConfig{Client: cli, Profile: profile, Logger: logger})
}

// NewRegistrar builds a Registrar.
func NewRegistrar(cfg RegistrarConfig) (*Registrar, error) {
	if cfg.Client == nil {
		return nil, errors.New("nrfreg: RegistrarConfig.Client is nil")
	}
	if cfg.Profile == nil {
		return nil, errors.New("nrfreg: RegistrarConfig.Profile is nil")
	}
	if cfg.Profile.NfInstanceId == uuid.Nil {
		return nil, errors.New("nrfreg: Profile.NfInstanceId is zero")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	interval := cfg.Interval
	if interval <= 0 {
		if cfg.Profile.HeartBeatTimer != nil && *cfg.Profile.HeartBeatTimer > 0 {
			// 60% of the negotiated heartbeat — leaves room for one
			// failed PATCH retry before the NRF marks SUSPENDED.
			interval = time.Duration(*cfg.Profile.HeartBeatTimer) * time.Second * 6 / 10
		} else {
			return nil, errors.New("nrfreg: Interval or a positive Profile.HeartBeatTimer is required")
		}
	}
	return &Registrar{
		client:   cfg.Client,
		profile:  cfg.Profile,
		interval: interval,
		logger:   cfg.Logger,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}, nil
}

// Name implements lifecycle.Component.
func (r *Registrar) Name() string { return "nrf-registrar" }

// Start PUTs the profile to the NRF and launches the heartbeat
// goroutine. The Register call retries with bounded backoff (default
// 2s × 30 attempts = 60s window) to tolerate the K8s "all NFs come
// up in parallel" pattern where the NRF's listener may not be
// accepting yet when peer NFs first reach for it. Failure after the
// retry window is fatal — callers will never find this NF if it's
// not in the NRF.
func (r *Registrar) Start(ctx context.Context) error {
	// Take the lock only to flip the guard — never across the retry
	// window, or a concurrent Stop would block behind it for up to
	// the full maxWait.
	r.mu.Lock()
	if r.starting {
		r.mu.Unlock()
		return errors.New("nrfreg: Registrar Start called twice")
	}
	r.starting = true
	r.mu.Unlock()

	var created bool
	err := startup.RetryStart(ctx, "nrf-registrar", func(rctx context.Context) error {
		c, e := r.client.Register(rctx, r.profile)
		if e != nil {
			return e
		}
		created = c
		return nil
	}, platformconfig.OperatorDuration("NRF_REG_START_RETRY_INTERVAL"),
		platformconfig.OperatorDuration("NRF_REG_START_RETRY_TIMEOUT"), r.logger)
	if err != nil {
		return fmt.Errorf("nrfreg: register: %w", err)
	}

	r.mu.Lock()
	if r.stopped {
		// Stop ran while we were registering — don't launch the
		// heartbeat; undo the registration we just made.
		r.mu.Unlock()
		dctx, cancel := context.WithTimeout(context.Background(), platformconfig.OperatorDuration("NRF_REG_OPERATION_TIMEOUT"))
		defer cancel()
		_ = r.client.Deregister(dctx, r.profile.NfInstanceId)
		return errors.New("nrfreg: stopped during Start")
	}
	r.started = true
	r.mu.Unlock()

	r.logger.Info("nrfreg: NF profile registered",
		"nfInstanceId", r.profile.NfInstanceId,
		"nfType", r.profile.NfType,
		"created", created,
		"heartbeatEvery", r.interval)
	go r.heartbeatLoop()
	return nil
}

// Stop cancels the heartbeat loop and best-effort DELETEs the
// profile. Idempotent.
func (r *Registrar) Stop(ctx context.Context) error {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return nil
	}
	r.stopped = true
	if !r.started {
		// Nothing registered, no heartbeat to reap. Setting stopped
		// above also tells an in-flight Start (mid-retry) to abort
		// rather than launch an orphaned heartbeat.
		r.mu.Unlock()
		return nil
	}
	close(r.stopCh)
	r.mu.Unlock()
	<-r.doneCh

	// Use a fresh ctx with timeout — the lifecycle Stop ctx may
	// already be canceled by the time we get here.
	dctx, cancel := context.WithTimeout(context.Background(), platformconfig.OperatorDuration("NRF_REG_OPERATION_TIMEOUT"))
	defer cancel()
	if err := r.client.Deregister(dctx, r.profile.NfInstanceId); err != nil {
		r.logger.Warn("nrfreg: deregister failed", "err", err)
		// Don't propagate — pod is shutting down anyway; the NRF will
		// age the profile out via missed heartbeats.
	}
	return nil
}

func (r *Registrar) heartbeatLoop() {
	defer close(r.doneCh)
	tick := time.NewTicker(r.interval)
	defer tick.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-tick.C:
			hctx, cancel := context.WithTimeout(context.Background(), platformconfig.OperatorDuration("NRF_REG_OPERATION_TIMEOUT"))
			if err := r.client.Heartbeat(hctx, r.profile.NfInstanceId); err != nil {
				r.logger.Warn("nrfreg: heartbeat failed", "err", err)
			}
			cancel()
		}
	}
}
