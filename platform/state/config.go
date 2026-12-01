// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package state

import (
	"fmt"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the Nudsf client tunables.
type Config struct {
	// Endpoint is the UDSF base URL ({apiRoot} per TS 29.501 §4.4.1).
	// Path components are appended; trailing slashes are stripped.
	// Example: "http://udsf.svc.cluster.local:8080"
	Endpoint string

	// APIVersion is appended to the path after "/nudsf-dr/". The
	// Rel-19 spec defines "v1" — see TS 29.598 §6.1.1.
	APIVersion string

	// RequestTimeout caps a single request's total duration (dial +
	// write + read). Surrounds the http.Client.Do call.
	RequestTimeout time.Duration

	// DialTimeout caps the initial TCP connect.
	DialTimeout time.Duration

	// IdleConnTimeout drops idle keep-alive connections after this
	// duration. Lower than the default 90s to surface UDSF restarts
	// sooner.
	IdleConnTimeout time.Duration

	// MaxIdleConnsPerHost caps the keep-alive pool retained PER UDSF
	// host. Go's default is 2 (http.DefaultMaxIdleConnsPerHost), which
	// is catastrophic for an NF: every UE-context op beyond the 2 pooled
	// connections gets a FRESH TCP connection that is closed on release,
	// and each closed connection holds an ephemeral port in TIME_WAIT
	// (60s). A 10K registration storm exhausts the node's
	// ip_local_port_range (32768–60999) in seconds and the AMF starts
	// failing with "dial tcp udsf:8080: connect: cannot assign requested
	// address" — measured live at the 10K rung (scale-tester
	// docs/CP-RUNGS.md). Sized so the steady-state pool covers the
	// NF's in-flight concurrency instead of thrashing.
	MaxIdleConnsPerHost int

	// MaxIdleConns caps the pool across all hosts (0 = unlimited).
	MaxIdleConns int

	// MaxConnsPerHost bounds TOTAL (active+idle) connections per host,
	// applying backpressure instead of unbounded socket growth under a
	// storm. 0 = unlimited (Go default). Keep >= MaxIdleConnsPerHost.
	MaxConnsPerHost int
}

// ConfigFromEnv reads platform/state config from environment variables.
//
//	UDSF_ENDPOINT          required — UDSF base URL
//	UDSF_API_VERSION       default "v1"        (TS 29.598 §6.1.1)
//	UDSF_REQUEST_TIMEOUT   default 5s
//	UDSF_DIAL_TIMEOUT      default 3s
//	UDSF_IDLE_CONN_TIMEOUT default 30s
//	UDSF_MAX_IDLE_CONNS_PER_HOST default 512  (Go's default of 2 causes
//	                             ephemeral-port exhaustion under storms)
//	UDSF_MAX_IDLE_CONNS          default 1024
//	UDSF_MAX_CONNS_PER_HOST      default 0 (unlimited)
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.Endpoint = config.MustString("UDSF_ENDPOINT")
	cfg.APIVersion = config.String("UDSF_API_VERSION", "")

	rt, err := config.Duration("UDSF_REQUEST_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.RequestTimeout = rt

	dt, err := config.Duration("UDSF_DIAL_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.DialTimeout = dt

	it, err := config.Duration("UDSF_IDLE_CONN_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.IdleConnTimeout = it

	// Connection-pool sizing. Defaults are deliberately large: the
	// failure mode they prevent (ephemeral-port exhaustion) is a hard
	// outage, while an oversized idle pool costs only file descriptors.
	mic, err := config.Int("UDSF_MAX_IDLE_CONNS_PER_HOST", 0)
	if err != nil {
		return cfg, err
	}
	cfg.MaxIdleConnsPerHost = mic

	mi, err := config.Int("UDSF_MAX_IDLE_CONNS", 0)
	if err != nil {
		return cfg, err
	}
	cfg.MaxIdleConns = mi

	mcp, err := config.Int("UDSF_MAX_CONNS_PER_HOST", 0)
	if err != nil {
		return cfg, err
	}
	cfg.MaxConnsPerHost = mcp

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate checks for internally-consistent values.
func (c Config) Validate() error {
	if c.Endpoint == "" {
		return fmt.Errorf("state: Endpoint is required")
	}
	if !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return fmt.Errorf("state: Endpoint must start with http:// or https:// (got %q)", c.Endpoint)
	}
	if c.APIVersion == "" {
		return fmt.Errorf("state: APIVersion is required (e.g. \"v1\")")
	}
	if c.RequestTimeout <= 0 {
		return fmt.Errorf("state: RequestTimeout must be > 0, got %v", c.RequestTimeout)
	}
	if c.DialTimeout <= 0 {
		return fmt.Errorf("state: DialTimeout must be > 0, got %v", c.DialTimeout)
	}
	return nil
}
