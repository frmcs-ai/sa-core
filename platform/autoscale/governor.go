// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// governor.go — the decision engine.
//
// Deliberately a PURE function of (samples, policy, state, now). No
// clock reads, no cluster calls, no I/O. Everything an operator would
// want to ask ("why did it scale at 04:12?", "why did it refuse?") is
// reproducible from recorded inputs, and every rule below is testable
// without a Kubernetes cluster — which matters, because the rules
// encode failure modes we cannot conveniently reproduce live.
package autoscale

import (
	"fmt"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// Direction is the outcome of one evaluation.
type Direction string

const (
	DirHold Direction = "hold"
	DirUp   Direction = "up"
	DirDown Direction = "down"
)

// Decision is one evaluation's full result, including its reasoning.
//
// Refused is the field that makes this reviewable: an autoscaler that
// silently does nothing is indistinguishable from one that is broken.
// When the governor declines an action the metric wanted, it says so.
type Decision struct {
	Target    string    `json:"target"`
	Direction Direction `json:"direction"`
	At        time.Time `json:"at"`

	From int `json:"from"`
	To   int `json:"to"`

	// Saturation and Binding are the evidence the decision rests on.
	Saturation float64 `json:"saturation"`
	Binding    string  `json:"binding"`
	Queued     float64 `json:"queued"`

	// Reason always explains the outcome, including for DirHold.
	Reason string `json:"reason"`

	// Refused is set when the observed load argued for an action that
	// policy declined. Suggest, when present, names what would help
	// instead — the difference between an actionable alert and a
	// shrug.
	Refused *Refusal `json:"refused,omitempty"`
}

// Refusal records a declined action.
type Refusal struct {
	Wanted  Direction `json:"wanted"`
	Why     string    `json:"why"`
	Suggest string    `json:"suggest,omitempty"`
	// Hard marks a bound that cannot be raised by configuration —
	// a protocol or platform limit. Operators need to know the
	// difference between "not allowed" and "not possible".
	Hard bool `json:"hard"`
}

// Changed reports whether the decision moves the replica count.
func (d Decision) Changed() bool { return d.Direction != DirHold && d.To != d.From }

// String renders a decision for a log line or the operator endpoint.
func (d Decision) String() string {
	base := fmt.Sprintf("%s %s %d->%d (saturation %.2f, binding %q): %s",
		d.Target, d.Direction, d.From, d.To, d.Saturation, d.Binding, d.Reason)
	if d.Refused != nil {
		base += fmt.Sprintf(" [refused %s: %s", d.Refused.Wanted, d.Refused.Why)
		if d.Refused.Suggest != "" {
			base += "; try: " + d.Refused.Suggest
		}
		base += "]"
	}
	return base
}

// observation is one retained sample.
type observation struct {
	at         time.Time
	saturation float64
	binding    string
	queued     float64
}

// Governor evaluates saturation against a policy over time.
//
// Not safe for concurrent Observe/Evaluate; drive it from one loop.
// That is a deliberate simplification — a governor consulted from two
// goroutines would make two decisions from the same evidence.
type Governor struct {
	policy Policy

	// floor is a TEMPORARY raise of the effective minimum, and it is
	// the ONLY channel through which a predictive or AI-originated
	// source can influence scaling. Deliberately the weakest possible
	// actuation:
	//
	//   - it can only ADD capacity, never remove any
	//   - it is still clamped by Max and HardMax
	//   - it expires on its own, so a stale prediction cannot pin the
	//     fleet high forever
	//   - it cannot bypass a refusal: if the binding resource says
	//     replicas will not help, they still will not be added
	//
	// A wrong prediction therefore costs money, never an outage. That
	// asymmetry is the whole safety argument for letting a forecast
	// touch a core network at all.
	floor floorGrant

	history []observation
	// lastAction / lastDir implement the cooldowns. Zero time means
	// "no action yet", which must NOT be treated as an infinitely old
	// action — see inCooldown.
	lastAction time.Time
	lastDir    Direction
}

// floorGrant is a time-bounded minimum-replica raise.
type floorGrant struct {
	min    int
	until  time.Time
	why    string
	source string
}

// active reports whether the grant is in force at now.
func (f floorGrant) active(now time.Time) bool {
	return f.min > 0 && now.Before(f.until)
}

// ProposeFloor raises the effective minimum until `until`.
//
// Clamped on both sides: never below the policy's own Min (a proposal
// cannot shrink the fleet), never above the effective ceiling
// including HardMax (a proposal cannot break a protocol bound). A
// proposal weaker than one already in force is ignored rather than
// applied, so a low-confidence source cannot undercut a stronger one
// that is still valid.
//
// Returns the floor actually granted, which may be lower than asked.
func (g *Governor) ProposeFloor(min int, until time.Time, why, source string, now time.Time) int {
	ceiling, _ := g.policy.ceiling()
	if min > ceiling {
		min = ceiling
	}
	if min < g.policy.Min {
		min = g.policy.Min
	}
	if g.floor.active(now) && min <= g.floor.min && !until.After(g.floor.until) {
		return g.floor.min
	}
	g.floor = floorGrant{min: min, until: until, why: why, source: source}
	return min
}

// ClearFloor drops any active grant. Used when a prediction is
// withdrawn (a cancelled service) rather than merely expiring.
func (g *Governor) ClearFloor() { g.floor = floorGrant{} }

// effectiveMin is the policy floor, raised by any active grant.
func (g *Governor) effectiveMin(now time.Time) (int, floorGrant) {
	if g.floor.active(now) && g.floor.min > g.policy.Min {
		return g.floor.min, g.floor
	}
	return g.policy.Min, floorGrant{}
}

// NewGovernor validates the policy and returns a governor.
func NewGovernor(p Policy) (*Governor, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &Governor{policy: p}, nil
}

// Policy returns the (validated, defaulted) policy in force.
func (g *Governor) Policy() Policy { return g.policy }

// Observe records a saturation report. Call on every scrape interval.
func (g *Governor) Observe(rep saturation.Report, now time.Time) {
	g.history = append(g.history, observation{
		at: now, saturation: rep.Saturation,
		binding: rep.Binding, queued: rep.TotalQueued,
	})
	// Retain a little more than the sustain window so Evaluate always
	// has full coverage of it.
	cutoff := now.Add(-2 * g.policy.SustainWindow)
	keep := g.history[:0]
	for _, o := range g.history {
		if !o.at.Before(cutoff) {
			keep = append(keep, o)
		}
	}
	g.history = keep
}

// Evaluate returns the decision for the current replica count.
//
// Order matters and is the safety argument:
//  1. cooldown      — never act faster than the last action can land
//  2. sustain       — never act on a single spike
//  3. scale-down    — the conservative branch, with the queue guard
//  4. scale-up      — subject to the binding-resource rules and bounds
func (g *Governor) Evaluate(current int, now time.Time) Decision {
	d := Decision{
		Target: g.policy.Target, Direction: DirHold,
		At: now, From: current, To: current,
	}
	if len(g.history) == 0 {
		d.Reason = "no saturation observed yet"
		return d
	}
	latest := g.history[len(g.history)-1]
	d.Saturation, d.Binding, d.Queued = latest.saturation, latest.binding, latest.queued

	// (0) An NF with no bounded resource cannot be scaled on evidence.
	// Acting on a saturation of 0 that merely means "unknown" would
	// scale the fleet DOWN on ignorance.
	if latest.binding == "" {
		d.Reason = "no bounded resource reported — the NF cannot say how close to its limit it is, so no evidence to act on"
		return d
	}

	// (1) PRE-WARM. An active floor grant is honoured before the
	// sustain checks, and that is deliberate: waiting for sustained
	// evidence is precisely the ~5-minute lag (sustain + cooldown + pod
	// start + pointer lease + NG Setup) that a forecast exists to beat.
	// Still bounded — the floor was clamped to Max/HardMax when granted,
	// and this can only ever raise the count.
	if floorMin, grant := g.effectiveMin(now); current < floorMin {
		to := floorMin
		if ceiling, _ := g.policy.ceiling(); to > ceiling {
			to = ceiling
		}
		if to > current {
			d.Direction, d.To = DirUp, to
			d.Reason = fmt.Sprintf("pre-warming to a floor of %d from %s: %s",
				floorMin, grant.source, grant.why)
			return d
		}
	}

	// (2) Cooldown.
	if until, in := g.inCooldown(now); in {
		d.Reason = fmt.Sprintf("cooling down after a %s action; %s remaining",
			g.lastDir, until.Round(time.Second))
		return d
	}

	// (3) Scale down — conservative branch first.
	if g.sustainedBelow(g.policy.ScaleDownBelow, now) {
		return g.considerDown(d, current, latest, now)
	}

	// (4) Scale up on observed evidence.
	if g.sustainedAbove(g.policy.ScaleUpAt, now) {
		return g.considerUp(d, current, latest)
	}

	d.Reason = fmt.Sprintf("saturation %.2f is inside the hysteresis band [%.2f, %.2f]",
		latest.saturation, g.policy.ScaleDownBelow, g.policy.ScaleUpAt)
	return d
}

func (g *Governor) considerDown(d Decision, current int, latest observation, now time.Time) Decision {
	// THE QUEUE GUARD. Utilisation can fall because work is BLOCKED,
	// not because the NF is idle: requests parked waiting on a
	// connection are not using it. Scaling down on that reading removes
	// capacity from something that is already stuck. Queued work is the
	// veto, and it is the single most important rule here.
	if latest.queued > 0 {
		d.Reason = fmt.Sprintf(
			"saturation %.2f is low but %.0f units of work are still queued — low utilisation with a backlog means blocked, not idle",
			latest.saturation, latest.queued)
		d.Refused = &Refusal{
			Wanted: DirDown,
			Why:    "work is queued; removing capacity would deepen the backlog",
		}
		return d
	}
	// Scale-down honours the RAISED floor, not the policy one: a
	// prediction that pre-warmed the fleet must not be undone by the
	// quiet minutes immediately before the load it predicted arrives.
	floorMin, grant := g.effectiveMin(now)
	if current <= floorMin {
		if grant.min > 0 {
			d.Reason = fmt.Sprintf("at the pre-warm floor of %d held by %s: %s",
				floorMin, grant.source, grant.why)
		} else {
			d.Reason = fmt.Sprintf("already at the floor of %d replicas", floorMin)
		}
		return d
	}
	to := current - g.policy.StepDown
	if to < floorMin {
		to = floorMin
	}
	d.Direction, d.To = DirDown, to
	d.Reason = fmt.Sprintf("saturation held below %.2f for %s with nothing queued",
		g.policy.ScaleDownBelow, g.policy.SustainWindow)
	return d
}

func (g *Governor) considerUp(d Decision, current int, latest observation) Decision {
	rule := g.policy.ruleFor(latest.binding)

	// The binding-resource rules. This is what separates this from a
	// CPU-threshold HPA: adding replicas is only a remedy for some
	// kinds of saturation, and is actively harmful for others.
	switch rule.Action {
	case ActionRefuse:
		d.Reason = fmt.Sprintf("saturation %.2f is high but bound by %q, which replicas do not relieve",
			latest.saturation, latest.binding)
		d.Refused = &Refusal{Wanted: DirUp, Why: rule.Why, Suggest: rule.Suggest}
		return d
	case ActionEscalate:
		d.Reason = fmt.Sprintf("saturation %.2f bound by %q needs investigation, not replicas",
			latest.saturation, latest.binding)
		d.Refused = &Refusal{Wanted: DirUp, Why: rule.Why, Suggest: rule.Suggest}
		return d
	}

	ceiling, hard := g.policy.ceiling()
	if current >= ceiling {
		why := fmt.Sprintf("already at the ceiling of %d replicas", ceiling)
		suggest := "raise Max, or add another AMF set"
		if hard {
			why = g.policy.HardMaxWhy
			suggest = "add another set — this bound cannot be raised"
		}
		d.Reason = fmt.Sprintf("saturation %.2f warrants more capacity but %s", latest.saturation, why)
		d.Refused = &Refusal{Wanted: DirUp, Why: why, Suggest: suggest, Hard: hard}
		return d
	}

	to := current + g.policy.StepUp
	if to > ceiling {
		to = ceiling
	}
	d.Direction, d.To = DirUp, to
	d.Reason = fmt.Sprintf("saturation held above %.2f for %s, bound by %q which replicas relieve",
		g.policy.ScaleUpAt, g.policy.SustainWindow, latest.binding)
	return d
}

// Record tells the governor an action was applied, starting its
// cooldown. Call ONLY after the actuator succeeded — recording a
// failed action would silence the governor for a cooldown while
// nothing had changed.
func (g *Governor) Record(d Decision, now time.Time) {
	if !d.Changed() {
		return
	}
	g.lastAction, g.lastDir = now, d.Direction
}

func (g *Governor) inCooldown(now time.Time) (time.Duration, bool) {
	if g.lastAction.IsZero() {
		return 0, false
	}
	window := g.policy.CooldownUp
	if g.lastDir == DirDown {
		window = g.policy.CooldownDown
	}
	elapsed := now.Sub(g.lastAction)
	if elapsed >= window {
		return 0, false
	}
	return window - elapsed, true
}

// sustainedAbove reports whether EVERY sample covering the window is
// above the threshold, and that the window is actually covered. A
// partially-filled window must not count as sustained — that is how a
// governor acts on its first two samples after a restart.
func (g *Governor) sustainedAbove(threshold float64, now time.Time) bool {
	return g.sustained(now, func(o observation) bool { return o.saturation > threshold })
}

func (g *Governor) sustainedBelow(threshold float64, now time.Time) bool {
	return g.sustained(now, func(o observation) bool { return o.saturation < threshold })
}

func (g *Governor) sustained(now time.Time, pred func(observation) bool) bool {
	start := now.Add(-g.policy.SustainWindow)
	var inWindow int
	for _, o := range g.history {
		if o.at.Before(start) {
			continue
		}
		if !pred(o) {
			return false
		}
		inWindow++
	}
	if inWindow < 2 {
		// One sample is not a trend, and zero is not evidence.
		return false
	}
	// The oldest retained sample must reach back to the window start,
	// otherwise the governor has simply not been watching long enough.
	return !g.history[0].at.After(start)
}
