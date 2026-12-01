// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package autoscale turns per-NF saturation into bounded, explainable
// scaling decisions.
//
// # WHY NOT JUST AN HPA
//
// deploy/k8s/overlays/ha-multinode/hpa.yaml scales the AMF on CPU at
// 70%. At the 10,000-UE rung the AMF's CPU was IDLE while registrations
// failed, because the binding resource was a downstream connection
// pool. A CPU-driven autoscaler does nothing in that failure — and if
// CPU had happened to be high, it would have added replicas that each
// opened more connections to the same saturated UDSF, making it worse.
//
// So the input signal here is not CPU and not even a bare saturation
// ratio. It is saturation PLUS THE NAME OF THE BINDING RESOURCE
// (platform/observability/saturation), because the correct action
// depends entirely on what is running out:
//
//	nas-dispatch / goroutines binding -> more replicas help
//	udsf-pool binding                 -> more replicas make it WORSE
//
// An autoscaler that cannot tell those apart is not safe on a core
// network, which is why this one refuses rather than guesses.
//
// WHAT "POLICY-BOUNDED" MEANS
//
// Every decision is constrained by bounds the operator declares, and
// by bounds the PROTOCOL declares. The governor cannot exceed them
// even if the metric screams:
//
//   - count bounds  — Min/Max replicas
//   - protocol bounds — an AMF set holds at most 64 members, because
//     the AMF Pointer is 6 bits (TS 23.003 §2.10.1). No amount of load
//     makes a 65th replica possible; it would fail to lease a pointer
//     and never serve. This is a hard bound, not a tunable.
//   - rate bounds   — step size and cooldowns, so a decision cannot
//     outrun the time replicas take to become useful
//   - sustain bounds — a threshold must hold for a whole window, so a
//     single scrape spike cannot move the fleet
//   - refusal rules — per binding resource, whether scaling helps
//
// Every Decision carries its reason, including every refusal, so the
// operator (and the advisory layer above this) can see not just what
// was done but what was declined and why.
package autoscale

import (
	"errors"
	"fmt"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Action says what the governor may do when a given resource is the
// binding one.
type Action string

const (
	// ActionScale — more replicas relieve this resource.
	ActionScale Action = "scale"

	// ActionRefuse — replicas do NOT relieve this resource and may
	// amplify it. The canonical case is a shared downstream pool:
	// every new replica adds load to the thing already saturated.
	ActionRefuse Action = "refuse"

	// ActionEscalate — replicas do not help and a human (or the
	// advisory layer) should look. Used where the fix is a config or
	// capacity change elsewhere, not a replica count.
	ActionEscalate Action = "escalate"
)

// Rule is what to do when a named resource is binding.
type Rule struct {
	Action Action

	// Why is surfaced verbatim in the Decision. Write it for the
	// operator reading an alert at 03:00, not for the code.
	Why string

	// Suggest names the thing that WOULD help, when known. Empty is
	// fine. This is the most useful field in a refusal: "don't scale
	// the AMF, scale the UDSF" is actionable; "refused" is not.
	Suggest string
}

// Policy is the complete, declarative bound set for one workload.
type Policy struct {
	// Target is the workload being scaled ("amf"). Used in decisions,
	// metrics and logs; the actuator maps it to a real object.
	Target string

	// Min and Max are the operator's count bounds. Min is a floor for
	// availability, not an efficiency target — going below it breaks
	// the topology-spread contract that survives a node loss.
	Min, Max int

	// HardMax is a bound that comes from the protocol or the platform
	// rather than from operator preference, with HardMaxWhy naming it.
	// Zero means none. Kept separate from Max so a refusal can say
	// "this is impossible" rather than "this is not allowed" — the
	// operator can raise Max, but never HardMax.
	HardMax    int
	HardMaxWhy string

	// ScaleUpAt / ScaleDownBelow form a deliberately WIDE hysteresis
	// band. Narrow bands flap, and flapping an AMF is not free: each
	// new replica leases a pointer and each removed one strands the
	// GUTIs it minted.
	ScaleUpAt      float64
	ScaleDownBelow float64

	// StepUp / StepDown bound how much one decision may move. Scaling
	// down is deliberately slower than up: being briefly over-
	// provisioned costs money, being briefly under-provisioned drops
	// registrations.
	StepUp, StepDown int

	// CooldownUp / CooldownDown are the minimum gap after an action of
	// that direction. CooldownUp must exceed the time a replica needs
	// to become ready AND lease its pointer, or the governor will scale
	// again while the previous replicas are still starting.
	CooldownUp, CooldownDown time.Duration

	// SustainWindow is how long a threshold must hold before acting.
	// Every sample in the window must agree.
	SustainWindow time.Duration

	// Rules maps a binding resource name to its action. A resource with
	// no rule uses DefaultAction.
	Rules map[string]Rule

	// DefaultAction applies to resources with no rule. Defaults to
	// ActionScale via Validate — an unknown resource that is genuinely
	// binding is usually load, and refusing everything unknown would
	// make the governor useless as new sources are added.
	DefaultAction Action
}

// Validate fills defaults and rejects incoherent policies. A policy
// that cannot be satisfied is a configuration bug that must surface at
// startup, not at 03:00.
func (p *Policy) Validate() error {
	if p.Target == "" {
		return errors.New("autoscale: policy needs a Target")
	}
	if p.Min < 1 {
		return fmt.Errorf("autoscale: %s: Min must be >= 1, got %d", p.Target, p.Min)
	}
	if p.Max < p.Min {
		return fmt.Errorf("autoscale: %s: Max (%d) < Min (%d)", p.Target, p.Max, p.Min)
	}
	if p.HardMax > 0 && p.Max > p.HardMax {
		return fmt.Errorf("autoscale: %s: Max (%d) exceeds hard bound %d (%s)",
			p.Target, p.Max, p.HardMax, p.HardMaxWhy)
	}
	if p.ScaleUpAt <= 0 {
		p.ScaleUpAt = config.OperatorFloat64("AUTOSCALE_DEFAULT_SCALE_UP_AT")
	}
	if p.ScaleDownBelow <= 0 {
		p.ScaleDownBelow = config.OperatorFloat64("AUTOSCALE_DEFAULT_SCALE_DOWN_BELOW")
	}
	if p.ScaleDownBelow >= p.ScaleUpAt {
		// Overlapping thresholds guarantee oscillation: the same
		// saturation would be both "too high" and "too low".
		return fmt.Errorf("autoscale: %s: ScaleDownBelow (%.2f) must be < ScaleUpAt (%.2f)",
			p.Target, p.ScaleDownBelow, p.ScaleUpAt)
	}
	if p.StepUp <= 0 {
		p.StepUp = config.OperatorInt("AUTOSCALE_DEFAULT_STEP_UP")
	}
	if p.StepDown <= 0 {
		p.StepDown = config.OperatorInt("AUTOSCALE_DEFAULT_STEP_DOWN")
	}
	if p.CooldownUp <= 0 {
		p.CooldownUp = config.OperatorDuration("AUTOSCALE_DEFAULT_COOLDOWN_UP")
	}
	if p.CooldownDown <= 0 {
		p.CooldownDown = config.OperatorDuration("AUTOSCALE_DEFAULT_COOLDOWN_DOWN")
	}
	if p.SustainWindow <= 0 {
		p.SustainWindow = config.OperatorDuration("AUTOSCALE_DEFAULT_SUSTAIN_WINDOW")
	}
	if p.DefaultAction == "" {
		p.DefaultAction = ActionScale
	}
	return nil
}

// ruleFor returns the rule for a binding resource.
func (p *Policy) ruleFor(resource string) Rule {
	if r, ok := p.Rules[resource]; ok {
		return r
	}
	return Rule{Action: p.DefaultAction}
}

// ceiling is the effective upper bound and whether it is the HARD one.
//
// The comparison is <=, not <, and that matters: when an operator sets
// Max to exactly the protocol limit, the binding ceiling IS the hard
// bound. Reporting it as soft would tell them to "raise Max" — advice
// that cannot work, because the pointer space is 6 bits.
func (p *Policy) ceiling() (int, bool) {
	if p.HardMax > 0 && p.HardMax <= p.Max {
		return p.HardMax, true
	}
	return p.Max, false
}

// AMFSetPointerLimit is the number of AMFs one AMF Set can hold: the
// AMF Pointer is 6 bits (TS 23.003 §2.10.1). Exported because it is a
// protocol fact other packages reason about, not an autoscale opinion.
const AMFSetPointerLimit = 64

// AMFPolicy returns the default policy for an AMF set.
//
// The rules encode what step 2 measured. udsf-pool is a REFUSAL, not a
// scale trigger, because that is the failure this whole line of work
// came from: replicas do not relieve a saturated shared pool, they feed
// it.
func AMFPolicy(min, max int) Policy {
	return Policy{
		Target:     "amf",
		Min:        min,
		Max:        max,
		HardMax:    AMFSetPointerLimit,
		HardMaxWhy: "an AMF Set holds at most 64 members (6-bit AMF Pointer, TS 23.003 §2.10.1)",

		ScaleUpAt:      config.OperatorFloat64("AMF_AUTOSCALE_SCALE_UP_AT"),
		ScaleDownBelow: config.OperatorFloat64("AMF_AUTOSCALE_SCALE_DOWN_BELOW"),
		StepUp:         config.OperatorInt("AMF_AUTOSCALE_STEP_UP"),
		StepDown:       config.OperatorInt("AMF_AUTOSCALE_STEP_DOWN"),
		// A new AMF must start, pass readiness, lease an etcd pointer
		// and complete NG Setup with gNBs before it carries load.
		CooldownUp: config.OperatorDuration("AMF_AUTOSCALE_COOLDOWN_UP"),
		// Scaling an AMF down is not the inverse of scaling it up: the
		// departing replica's pointer returns to the pool and the GUTIs
		// it minted must be served by peers. Slow and reluctant.
		CooldownDown:  config.OperatorDuration("AMF_AUTOSCALE_COOLDOWN_DOWN"),
		SustainWindow: config.OperatorDuration("AMF_AUTOSCALE_SUSTAIN_WINDOW"),

		Rules: map[string]Rule{
			"udsf-pool": {
				Action:  ActionRefuse,
				Why:     "the shared state store is the bottleneck; each new AMF replica opens its own connections to the same UDSF and would deepen the queue rather than drain it",
				Suggest: "scale or shard the UDSF, or raise the AMF's per-instance pool ceiling",
			},
			"ngap-associations": {
				Action: ActionScale,
				Why:    "gNB associations spread across replicas, so more replicas genuinely reduce per-instance load",
			},
			"nas-dispatch": {
				Action: ActionScale,
				Why:    "NAS procedures in flight are compute the set can share out",
			},
			"gmm-latency": {
				Action: ActionScale,
				Why:    "dispatch tail latency is rising; more replicas shorten each instance's queue",
			},
			"goroutines": {
				Action:  ActionEscalate,
				Why:     "approaching the runtime's thread ceiling, which usually means a leak or a blocking syscall path rather than honest load",
				Suggest: "check for stuck goroutines before adding replicas",
			},
		},
		DefaultAction: ActionScale,
	}
}
