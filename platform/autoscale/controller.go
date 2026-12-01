// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// controller.go — the lifecycle component that runs the loop, plus the
// operator endpoint.
package autoscale

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// Config wires a Controller.
type Config struct {
	Policy   Policy
	Mode     Mode
	Interval time.Duration

	// Sat is the saturation registry to observe. Required.
	Sat *saturation.Registry

	// Act applies decisions. Required in ModeEnforce; in ModeAdvisory
	// it is only read for the current replica count.
	Act Actuator

	Report *Reporter
	Log    *slog.Logger
}

// Controller evaluates saturation on an interval and applies the
// policy. Implements lifecycle.Component.
type Controller struct {
	cfg Config
	gov *Governor

	stop chan struct{}
	wg   sync.WaitGroup
	once sync.Once
}

// New builds a Controller. Fails fast on an invalid policy or missing
// dependency — an autoscaler that starts half-configured is worse than
// one that refuses to start.
func New(cfg Config) (*Controller, error) {
	if cfg.Sat == nil {
		return nil, fmt.Errorf("autoscale: %s: Sat registry is required", cfg.Policy.Target)
	}
	if cfg.Act == nil {
		return nil, fmt.Errorf("autoscale: %s: Actuator is required", cfg.Policy.Target)
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Interval <= 0 {
		cfg.Interval = config.OperatorDuration("AUTOSCALE_DEFAULT_INTERVAL")
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeAdvisory
	}
	if cfg.Mode != ModeAdvisory && cfg.Mode != ModeEnforce {
		return nil, fmt.Errorf("autoscale: %s: unknown mode %q", cfg.Policy.Target, cfg.Mode)
	}
	gov, err := NewGovernor(cfg.Policy)
	if err != nil {
		return nil, err
	}
	return &Controller{cfg: cfg, gov: gov, stop: make(chan struct{})}, nil
}

func (c *Controller) Name() string { return "autoscale-" + c.cfg.Policy.Target }

// Governor exposes the decision engine so a predictive source can
// propose a floor to it (platform/advisor). Deliberately the ONLY
// handle handed out: a proposer can raise the floor within bounds and
// do nothing else.
func (c *Controller) Governor() *Governor { return c.gov }

func (c *Controller) Start(_ context.Context) error {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		t := time.NewTicker(c.cfg.Interval)
		defer t.Stop()
		for {
			select {
			case <-c.stop:
				return
			case <-t.C:
				c.tick(time.Now())
			}
		}
	}()
	p := c.gov.Policy()
	c.cfg.Log.Info("autoscale: controller started",
		"target", p.Target, "mode", c.cfg.Mode,
		"min", p.Min, "max", p.Max, "hardMax", p.HardMax,
		"scaleUpAt", p.ScaleUpAt, "scaleDownBelow", p.ScaleDownBelow,
		"interval", c.cfg.Interval)
	return nil
}

// tick is one evaluation. Split out so tests drive it with a supplied
// clock instead of waiting on a ticker.
func (c *Controller) tick(now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("AUTOSCALE_OPERATION_TIMEOUT"))
	defer cancel()

	c.gov.Observe(c.cfg.Sat.Snapshot(), now)

	current, err := c.cfg.Act.Replicas(ctx, c.cfg.Policy.Target)
	if err != nil {
		c.cfg.Log.Warn("autoscale: cannot read replica count — skipping evaluation",
			"target", c.cfg.Policy.Target, "err", err)
		return
	}

	d := c.gov.Evaluate(current, now)
	c.cfg.Report.Report(d, c.cfg.Mode)

	if !d.Changed() || c.cfg.Mode != ModeEnforce {
		return
	}
	if err := c.cfg.Act.Scale(ctx, d.Target, d.To); err != nil {
		// Do NOT Record: an action that failed must not start a
		// cooldown, or the governor goes quiet while nothing changed.
		c.cfg.Log.Error("autoscale: scale failed",
			"target", d.Target, "to", d.To, "err", err)
		return
	}
	c.gov.Record(d, now)
}

func (c *Controller) Stop(_ context.Context) error {
	c.once.Do(func() { close(c.stop) })
	c.wg.Wait()
	return nil
}

// Handler serves the current policy and the last decision. Mounted on
// the probe listener beside /saturation: when an operator asks "why is
// this not scaling?", the answer should be one curl away.
func Handler(c *Controller) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p := c.gov.Policy()
		last := c.cfg.Report.Last()

		if strings.Contains(req.Header.Get("Accept"), "application/json") ||
			req.URL.Query().Get("format") == "json" {
			w.Header().Set("Content-Type", "application/json")
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			_ = enc.Encode(struct {
				Mode     Mode     `json:"mode"`
				Policy   Policy   `json:"policy"`
				Decision Decision `json:"lastDecision"`
			}{c.cfg.Mode, p, last})
			return
		}

		var b strings.Builder
		fmt.Fprintf(&b, "%s  mode=%s\n\n", p.Target, c.cfg.Mode)
		fmt.Fprintf(&b, "  bounds       %d..%d replicas", p.Min, p.Max)
		if p.HardMax > 0 {
			fmt.Fprintf(&b, "  (hard ceiling %d: %s)", p.HardMax, p.HardMaxWhy)
		}
		fmt.Fprintf(&b, "\n  thresholds   up >%.2f, down <%.2f, sustained %s\n",
			p.ScaleUpAt, p.ScaleDownBelow, p.SustainWindow)
		fmt.Fprintf(&b, "  rate         +%d/-%d, cooldown up %s / down %s\n\n",
			p.StepUp, p.StepDown, p.CooldownUp, p.CooldownDown)

		if last.Target == "" {
			b.WriteString("  no decision yet\n")
		} else {
			fmt.Fprintf(&b, "  last decision (%s)\n    %s\n",
				last.At.Format(time.RFC3339), last.String())
		}
		if c.cfg.Mode == ModeAdvisory {
			b.WriteString("\n  advisory mode: decisions are reported, never applied.\n")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(b.String()))
	})
}
