// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// actuator.go — applying (or deliberately not applying) a decision,
// and the Prometheus surface that makes advisory mode useful.
package autoscale

import (
	"context"
	"log/slog"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Actuator applies a scaling decision.
//
// Replicas returns the current count; Scale sets it. Both may fail, and
// a failure must NOT be recorded as an action — see Governor.Record.
type Actuator interface {
	Replicas(ctx context.Context, target string) (int, error)
	Scale(ctx context.Context, target string, to int) error
}

// Mode selects whether decisions are applied.
type Mode string

const (
	// ModeAdvisory evaluates and reports but never scales. THE
	// DEFAULT, on purpose: an operator will not hand replica control
	// of a core network to a new component on day one, and advisory
	// mode is how the policy earns trust — you can watch what it would
	// have done, against real load, with zero risk.
	ModeAdvisory Mode = "advisory"

	// ModeEnforce applies decisions.
	ModeEnforce Mode = "enforce"
)

// AdvisoryActuator reports the current replica count from a fixed
// source and refuses to scale. Used in ModeAdvisory and in tests.
type AdvisoryActuator struct {
	// Current supplies the observed replica count. In a real
	// deployment this reads the workload; in tests it is a stub.
	Current func(target string) int
}

func (a AdvisoryActuator) Replicas(_ context.Context, target string) (int, error) {
	if a.Current == nil {
		return 0, nil
	}
	return a.Current(target), nil
}

// Scale is a no-op. Advisory mode must never mutate anything, so this
// deliberately does not even log — the Reporter already records the
// decision, and a second line would imply something happened.
func (a AdvisoryActuator) Scale(context.Context, string, int) error { return nil }

// ---------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------

// Reporter records decisions to logs and Prometheus.
//
// The metrics are what make advisory mode pay for itself: run for a
// week, then look at how often the policy WOULD have scaled and how
// often it refused. That is the evidence for switching to enforce.
type Reporter struct {
	log *slog.Logger

	mu   sync.Mutex
	last Decision

	decisions *prometheus.CounterVec
	refusals  *prometheus.CounterVec
	desired   *prometheus.GaugeVec
	current   *prometheus.GaugeVec
}

// NewReporter builds a Reporter and registers its metrics.
func NewReporter(reg prometheus.Registerer, log *slog.Logger) *Reporter {
	r := &Reporter{
		log: log,
		decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mmt_autoscale_decisions_total",
			Help: "Scaling decisions by direction and the resource that was binding when they were made.",
		}, []string{"target", "direction", "binding", "mode"}),
		refusals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mmt_autoscale_refusals_total",
			Help: "Actions the observed load argued for but policy declined, by the resource that was binding. A rising count here is a capacity problem replicas cannot fix.",
		}, []string{"target", "wanted", "binding", "hard"}),
		desired: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "mmt_autoscale_desired_replicas",
			Help: "Replica count the policy would set. In advisory mode this diverges from the actual count, and the gap is the recommendation.",
		}, []string{"target"}),
		current: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "mmt_autoscale_current_replicas",
			Help: "Replica count observed at the last evaluation.",
		}, []string{"target"}),
	}
	if reg != nil {
		reg.MustRegister(r.decisions, r.refusals, r.desired, r.current)
	}
	return r
}

// Report records one decision.
func (r *Reporter) Report(d Decision, mode Mode) {
	r.mu.Lock()
	r.last = d
	r.mu.Unlock()

	binding := d.Binding
	if binding == "" {
		binding = "none"
	}
	r.decisions.WithLabelValues(d.Target, string(d.Direction), binding, string(mode)).Inc()
	r.desired.WithLabelValues(d.Target).Set(float64(d.To))
	r.current.WithLabelValues(d.Target).Set(float64(d.From))

	if d.Refused != nil {
		hard := "false"
		if d.Refused.Hard {
			hard = "true"
		}
		r.refusals.WithLabelValues(d.Target, string(d.Refused.Wanted), binding, hard).Inc()
		// A refusal is the interesting event: load wanted something and
		// policy said no. Always log it, in both modes.
		r.log.Warn("autoscale: action refused",
			"target", d.Target, "wanted", d.Refused.Wanted,
			"saturation", d.Saturation, "binding", d.Binding,
			"why", d.Refused.Why, "suggest", d.Refused.Suggest,
			"hard", d.Refused.Hard)
		return
	}
	if d.Changed() {
		verb := "applied"
		if mode == ModeAdvisory {
			verb = "recommended (advisory mode — nothing changed)"
		}
		r.log.Info("autoscale: scale "+verb,
			"target", d.Target, "direction", d.Direction,
			"from", d.From, "to", d.To,
			"saturation", d.Saturation, "binding", d.Binding,
			"reason", d.Reason)
	}
}

// Last returns the most recent decision, for the operator endpoint.
func (r *Reporter) Last() Decision {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}
