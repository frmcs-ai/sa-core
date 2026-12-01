// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// autoscale.go — the AMF's autoscaling wiring.
//
// The governor and its bounds live in platform/autoscale; this file
// only decides whether to build one and how it observes the fleet.
//
// DEFAULT IS ADVISORY AND THAT IS THE POINT. Handing replica control of
// a core network to a new component on day one is not a reasonable ask.
// In advisory mode the controller reports the decision it would have
// made, and — more usefully — every action it REFUSED, which is how the
// policy earns the right to be switched to enforce.
package amf

import (
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/autoscale"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// newAutoscaleController builds the AMF's controller, or returns
// (nil, nil) when autoscaling is switched off.
//
// Env:
//
//	AMF_AUTOSCALE           "off" (default) | "advisory" | "enforce"
//	AMF_AUTOSCALE_MIN       replica floor, default 3
//	AMF_AUTOSCALE_MAX       replica ceiling, default 8 (capped at 64)
//	AMF_AUTOSCALE_INTERVAL  evaluation period, default 15s
//	AMF_REPLICAS            the set's current size, for the advisory
//	                        actuator (a Downward-API value in K8s)
func newAutoscaleController(cfg Config, sat *saturation.Registry,
	reg *metrics.Registry, log *slog.Logger) (*autoscale.Controller, error) {

	if cfg.AutoscaleMode == "" || cfg.AutoscaleMode == "off" {
		return nil, nil
	}
	mode := autoscale.Mode(cfg.AutoscaleMode)
	if mode != autoscale.ModeAdvisory && mode != autoscale.ModeEnforce {
		return nil, fmt.Errorf("amf: AMF_AUTOSCALE must be off|advisory|enforce, got %q", cfg.AutoscaleMode)
	}

	min, max := cfg.AutoscaleMin, cfg.AutoscaleMax
	if min <= 0 {
		return nil, fmt.Errorf("amf: AMF_AUTOSCALE_MIN must be explicitly positive when autoscaling is enabled")
	}
	if max <= 0 {
		return nil, fmt.Errorf("amf: AMF_AUTOSCALE_MAX must be explicitly positive when autoscaling is enabled")
	}
	if cfg.Replicas <= 0 {
		return nil, fmt.Errorf("amf: AMF_REPLICAS must be explicitly positive when autoscaling is enabled")
	}
	// Clamp rather than reject: an operator who asks for more replicas
	// than the pointer space allows has made an understandable mistake,
	// and refusing to start the AMF over an autoscaling preference
	// would be a worse outcome than capping it and saying so.
	if max > autoscale.AMFSetPointerLimit {
		log.Warn("amf: autoscale Max capped at the AMF Set pointer limit",
			"requested", max, "capped", autoscale.AMFSetPointerLimit,
			"why", "the AMF Pointer is 6 bits (TS 23.003 §2.10.1) — beyond this, add another set")
		max = autoscale.AMFSetPointerLimit
	}
	if min > max {
		return nil, fmt.Errorf("amf: AMF_AUTOSCALE_MIN (%d) > MAX (%d)", min, max)
	}

	// ENFORCE needs a real actuator. There is none wired yet — scaling
	// a Deployment means an in-cluster API client and a ServiceAccount
	// with patch rights on scale subresources, which is a deployment
	// decision, not a library one. Refusing here is the honest failure:
	// silently degrading enforce to advisory would leave an operator
	// believing their core scales itself when it does not.
	if mode == autoscale.ModeEnforce {
		return nil, fmt.Errorf(
			"amf: AMF_AUTOSCALE=enforce needs a scaling actuator, which is not wired in this build; " +
				"use advisory and drive scaling from mmt_autoscale_desired_replicas")
	}

	ctl, err := autoscale.New(autoscale.Config{
		Policy:   autoscale.AMFPolicy(min, max),
		Mode:     mode,
		Interval: cfg.AutoscaleInterval,
		Sat:      sat,
		Act: autoscale.AdvisoryActuator{
			Current: func(string) int { return currentReplicas(cfg) },
		},
		Report: autoscale.NewReporter(reg, log),
		Log:    log,
	})
	if err != nil {
		return nil, err
	}
	return ctl, nil
}

// currentReplicas reports the set's size as this pod understands it.
//
// Read from configuration rather than discovered, because an AMF pod
// has no business holding cluster-read credentials just to count its
// siblings. In K8s this is a Downward-API-ish value the deployment
// sets; when absent we report the policy floor, which makes the
// advisory recommendation relative to a known baseline instead of to
// zero. Reporting zero would look like an empty fleet and argue for a
// large scale-up on every evaluation.
func currentReplicas(cfg Config) int {
	return cfg.Replicas
}

// autoscaleConfigFromEnv reads the autoscaling knobs.
func autoscaleConfigFromEnv(cfg *Config, get func(string, string) string) error {
	cfg.AutoscaleMode = get("AMF_AUTOSCALE", "")
	for _, f := range []struct {
		env string
		dst *int
	}{
		{"AMF_AUTOSCALE_MIN", &cfg.AutoscaleMin},
		{"AMF_AUTOSCALE_MAX", &cfg.AutoscaleMax},
		{"AMF_REPLICAS", &cfg.Replicas},
	} {
		raw := get(f.env, "")
		if raw == "" {
			continue
		}
		v, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("amf: %s: %w", f.env, err)
		}
		*f.dst = v
	}
	if raw := get("AMF_DRAIN_DEADLINE", ""); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("amf: AMF_DRAIN_DEADLINE: %w", err)
		}
		cfg.DrainDeadline = d
	}
	if raw := get("AMF_AUTOSCALE_INTERVAL", ""); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("amf: AMF_AUTOSCALE_INTERVAL: %w", err)
		}
		cfg.AutoscaleInterval = d
	}
	return nil
}
