// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package scheduler

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
)

// FireFunc is the dispatcher-facing callback the scheduler invokes
// when a timer expires. ctx is bounded to cfg.FireTimeout (the time
// budget for one OnFire dispatch — the leader moves on to the next
// due timer after this regardless of completion). entityKey and ev
// come from the original TimerOp the Handler returned.
type FireFunc func(ctx context.Context, entityKey string, ev fsm.Event)

// Config wires a Scheduler. See package doc for the key layout and
// fire-loop semantics this drives.
type Config struct {
	// Leader is the etcd-backed leader-election client. Its Etcd()
	// session is reused for timer-storage KV ops; its Lock() is the
	// fire-loop campaign. MUST be Started before Scheduler.Start.
	Leader *leader.Client

	// Prefix is the etcd key prefix under which all of this
	// scheduler's keys live. Convention: "/mmt/{nf-name}/timers/"
	// (e.g. "/mmt/amf/timers/").
	Prefix string

	// Tick is the maximum interval between leader fire-loop passes
	// when no near-due timer is known. Sets an upper bound on
	// detection latency for newly-armed timers and on stepdown-
	// to-takeover latency. Default 1s; production tune 200ms–2s.
	Tick time.Duration

	// MaxFirePerPass caps how many due timers ONE fire pass reads and
	// dispatches. Default 512.
	//
	// This is the bound that was missing: the pass used to request the
	// entire byfire keyspace and merely stop ITERATING at the first
	// future entry, so etcd shipped every armed timer in the NF on
	// every pass. With one supervision timer per registered UE, that is
	// the whole subscriber population crossing the wire every Tick.
	//
	// A full page is not a loss: firePass returns immediately and the
	// next pass continues, so a backlog drains in bounded bites.
	MaxFirePerPass int

	// FireTimeout caps a single OnFire dispatch. The leader does not
	// block the wheel waiting for a slow handler past this budget.
	// Default 5s.
	FireTimeout time.Duration

	// OperationTimeout caps a single etcd RPC issued by Arm / Cancel /
	// the fire loop's range scan. Default 3s.
	OperationTimeout time.Duration

	// LeaderRetry caps the backoff between failed leader-acquire
	// attempts. Default 1s.
	LeaderRetry time.Duration

	// OnFire is the callback invoked for each expired timer. Required.
	OnFire FireFunc
}

// ConfigFromEnv loads scheduler config from the environment.
//
//	SCHEDULER_PREFIX            required — e.g. "/mmt/amf/timers/"
//	SCHEDULER_TICK              default 1s
//	SCHEDULER_FIRE_TIMEOUT      default 5s
//	SCHEDULER_OPERATION_TIMEOUT default 3s
//	SCHEDULER_LEADER_RETRY      default 1s
//
// Leader and OnFire are wired in code, not env.
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.Prefix = strings.TrimSpace(config.MustString("SCHEDULER_PREFIX"))

	tick, err := config.Duration("SCHEDULER_TICK", 0)
	if err != nil {
		return cfg, err
	}
	cfg.Tick = tick

	fto, err := config.Duration("SCHEDULER_FIRE_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.FireTimeout = fto

	oto, err := config.Duration("SCHEDULER_OPERATION_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.OperationTimeout = oto

	lr, err := config.Duration("SCHEDULER_LEADER_RETRY", 0)
	if err != nil {
		return cfg, err
	}
	cfg.LeaderRetry = lr

	return cfg, nil
}

// Validate checks the required fields and normalises defaults.
func (c *Config) Validate() error {
	if c.Leader == nil {
		return fmt.Errorf("scheduler: Leader is nil")
	}
	if c.OnFire == nil {
		return fmt.Errorf("scheduler: OnFire is nil")
	}
	if c.Prefix == "" {
		return fmt.Errorf("scheduler: Prefix is empty")
	}
	if !strings.HasSuffix(c.Prefix, "/") {
		c.Prefix += "/"
	}
	if c.Tick <= 0 {
		c.Tick = config.OperatorDuration("SCHEDULER_TICK")
	}
	if c.MaxFirePerPass <= 0 {
		c.MaxFirePerPass = config.OperatorInt("SCHEDULER_MAX_FIRE_PER_PASS")
	}
	if c.FireTimeout <= 0 {
		c.FireTimeout = config.OperatorDuration("SCHEDULER_FIRE_TIMEOUT")
	}
	if c.OperationTimeout <= 0 {
		c.OperationTimeout = config.OperatorDuration("SCHEDULER_OPERATION_TIMEOUT")
	}
	if c.LeaderRetry <= 0 {
		c.LeaderRetry = config.OperatorDuration("SCHEDULER_LEADER_RETRY")
	}
	return nil
}
