// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package leader

import (
	"fmt"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the etcd client tunables for leader election.
type Config struct {
	// Endpoints is the list of etcd peer addresses ("host:port").
	// At least one is required. Multiple are preferred for HA.
	Endpoints []string

	// DialTimeout caps an initial connection attempt.
	DialTimeout time.Duration

	// SessionTTL is the lease duration (seconds) backing a held lock.
	// On replica death, the lease expires after this many seconds and
	// peers can acquire the lock. Minimum 1; typical 10–30.
	SessionTTL int

	// OperationTimeout caps a single etcd RPC. Used by Check and as
	// the default Lock acquire deadline when ctx has no deadline of
	// its own.
	OperationTimeout time.Duration
}

// ConfigFromEnv reads platform/leader config from environment variables.
//
//	ETCD_ENDPOINTS         required — comma-separated host:port list
//	ETCD_DIAL_TIMEOUT      default 5s
//	ETCD_SESSION_TTL       default 30  (seconds)
//	ETCD_OPERATION_TIMEOUT default 5s
func ConfigFromEnv() (Config, error) {
	var cfg Config
	raw := config.MustString("ETCD_ENDPOINTS")
	for _, e := range strings.Split(raw, ",") {
		e = strings.TrimSpace(e)
		if e != "" {
			cfg.Endpoints = append(cfg.Endpoints, e)
		}
	}

	dt, err := config.Duration("ETCD_DIAL_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.DialTimeout = dt

	ttl, err := config.Int("ETCD_SESSION_TTL", 0)
	if err != nil {
		return cfg, err
	}
	cfg.SessionTTL = ttl

	ot, err := config.Duration("ETCD_OPERATION_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.OperationTimeout = ot

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate checks for internally-consistent values.
func (c Config) Validate() error {
	if len(c.Endpoints) == 0 {
		return fmt.Errorf("leader: at least one etcd Endpoint is required")
	}
	if c.DialTimeout <= 0 {
		return fmt.Errorf("leader: DialTimeout must be > 0, got %v", c.DialTimeout)
	}
	if c.SessionTTL < 1 {
		return fmt.Errorf("leader: SessionTTL must be >= 1 second, got %d", c.SessionTTL)
	}
	if c.OperationTimeout <= 0 {
		return fmt.Errorf("leader: OperationTimeout must be > 0, got %v", c.OperationTimeout)
	}
	return nil
}
