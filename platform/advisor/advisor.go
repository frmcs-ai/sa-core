// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// advisor.go — the loop that turns a timetable into pre-warm proposals
// and scaling history into advice.
//
// THE LLM IS OPTIONAL AND CANNOT INFLUENCE A PROPOSAL.
//
// Everything that touches replica counts here is deterministic
// arithmetic over a published timetable. A Narrator, when configured,
// receives a read-only Brief and returns PROSE — an explanation for a
// human. It never returns a number this package acts on. Run with no
// Narrator at all and the pre-warm behaviour is byte-identical; you
// lose only the narrative.
//
// That split is the point. An operator can adopt timetable pre-warming
// without adopting a language model in their core network, and can add
// the narration later purely as an operations aid.
package advisor

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"

	"github.com/makemytechnology/mmt-studio-core/platform/autoscale"
)

// Config wires an Advisor.
type Config struct {
	// Target names the workload advised ("amf").
	Target string

	// Area scopes the timetable to this core's geography. Empty means
	// "all movements", correct for a single-region deployment.
	Area string

	// Lead is how far ahead to look. MUST exceed the reactive loop's
	// own latency or pre-warming achieves nothing; see Validate.
	Lead time.Duration

	// Horizon is how much of the timetable past Lead to consider.
	Horizon time.Duration

	// Interval is how often to re-evaluate.
	Interval time.Duration

	// Model converts devices to replicas.
	Model CapacityModel

	// Gov receives proposals. Required.
	Gov *autoscale.Governor

	// Reload, when non-nil, is called each tick to pick up a revised
	// timetable. Returning (nil, nil) means "unchanged". An error is
	// logged and the CURRENT timetable is kept — a bad edit must not
	// silently disable prediction.
	Reload func() (*Timetable, error)

	// Narrate, when non-nil, produces prose explanations. Optional and
	// never consulted for a number.
	Narrate Narrator

	Log *slog.Logger
}

// minimumUsefulLead is the reactive loop's own latency: sustain window
// + cooldown + pod start + pointer lease + NG Setup. A shorter lead
// would ask for capacity that cannot arrive before the load does.
var minimumUsefulLead = config.OperatorDuration("ADVISOR_MINIMUM_USEFUL_LEAD")

func (c *Config) validate() error {
	if c.Target == "" {
		return fmt.Errorf("advisor: Target is required")
	}
	if c.Gov == nil {
		return fmt.Errorf("advisor: %s: Governor is required", c.Target)
	}
	if c.Lead <= 0 {
		c.Lead = config.OperatorDuration("AMF_ADVISOR_LEAD")
	}
	if c.Lead < minimumUsefulLead {
		return fmt.Errorf(
			"advisor: %s: Lead %s is shorter than the reactive loop's own latency (%s) — "+
				"pre-warming with it would arrive no earlier than reacting",
			c.Target, c.Lead, minimumUsefulLead)
	}
	if c.Horizon <= 0 {
		c.Horizon = config.OperatorDuration("AMF_ADVISOR_HORIZON")
	}
	if c.Interval <= 0 {
		c.Interval = config.OperatorDuration("AMF_ADVISOR_INTERVAL")
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	c.Model = c.Model.normalise()
	return nil
}

// Advice is one evaluation's output: what the timetable implies, what
// floor was granted, and (optionally) prose.
type Advice struct {
	At       time.Time `json:"at"`
	Target   string    `json:"target"`
	Forecast Forecast  `json:"forecast"`

	// GrantedFloor is what the governor actually accepted, which may be
	// lower than the forecast asked for — clamped by Max or HardMax.
	// When it is lower, Clamped says so, because a silently-trimmed
	// pre-warm looks like a working one right up until it is not
	// enough.
	GrantedFloor int  `json:"grantedFloor"`
	Clamped      bool `json:"clamped"`

	// Narrative is prose from the Narrator, or empty.
	Narrative string `json:"narrative,omitempty"`
}

// Advisor runs the prediction loop.
type Advisor struct {
	cfg Config
	tt  *Timetable

	mu   sync.RWMutex
	last Advice

	stop chan struct{}
	wg   sync.WaitGroup
	once sync.Once
}

// New builds an Advisor. The timetable may be nil (no schedule loaded
// yet), in which case the advisor runs and proposes nothing — which is
// correct: absence of a timetable is absence of prediction, not a
// reason to guess.
func New(cfg Config, tt *Timetable) (*Advisor, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &Advisor{cfg: cfg, tt: tt, stop: make(chan struct{})}, nil
}

// SetTimetable swaps the schedule at runtime, for an operator pushing
// a revised plan.
func (a *Advisor) SetTimetable(tt *Timetable) {
	a.mu.Lock()
	a.tt = tt
	a.mu.Unlock()
}

func (a *Advisor) Name() string { return "advisor-" + a.cfg.Target }

func (a *Advisor) Start(context.Context) error {
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		t := time.NewTicker(a.cfg.Interval)
		defer t.Stop()
		for {
			select {
			case <-a.stop:
				return
			case <-t.C:
				a.Tick(context.Background(), time.Now())
			}
		}
	}()
	a.cfg.Log.Info("advisor: timetable-driven pre-warm started",
		"target", a.cfg.Target, "lead", a.cfg.Lead, "horizon", a.cfg.Horizon,
		"narrator", a.cfg.Narrate != nil)
	return nil
}

// Tick performs one evaluation. Exported so tests drive it with a
// supplied clock rather than waiting on the ticker.
func (a *Advisor) Tick(ctx context.Context, now time.Time) Advice {
	if a.cfg.Reload != nil {
		switch fresh, err := a.cfg.Reload(); {
		case err != nil:
			a.cfg.Log.Warn("advisor: timetable reload failed — keeping the current one",
				"target", a.cfg.Target, "err", err)
		case fresh != nil:
			a.SetTimetable(fresh)
			a.cfg.Log.Info("advisor: timetable reloaded",
				"target", a.cfg.Target, "movements", fresh.Len())
		}
	}

	a.mu.RLock()
	tt := a.tt
	a.mu.RUnlock()

	f := Predict(tt, a.cfg.Model, a.cfg.Area, now, a.cfg.Lead, a.cfg.Horizon)
	adv := Advice{At: now, Target: a.cfg.Target, Forecast: f}

	if f.Replicas > 0 {
		// Hold the floor until the predicted window ENDS, plus the lead
		// again as a tail: capacity must stay up while the movement is
		// still in the area, and dropping it the instant the window
		// opens would scale down exactly as the devices attach.
		until := f.Until.Add(a.cfg.Lead)
		granted := a.cfg.Gov.ProposeFloor(f.Replicas, until,
			f.Summary(), "timetable", now)
		adv.GrantedFloor = granted
		adv.Clamped = granted < f.Replicas

		if adv.Clamped {
			// Worth a WARN: the timetable says more capacity is needed
			// than policy permits, which is a planning signal, not a
			// transient.
			a.cfg.Log.Warn("advisor: pre-warm clamped by policy bounds",
				"target", a.cfg.Target, "wanted", f.Replicas, "granted", granted,
				"forecast", f.Summary())
		} else {
			a.cfg.Log.Info("advisor: pre-warm floor proposed",
				"target", a.cfg.Target, "floor", granted,
				"until", until.Format(time.RFC3339), "forecast", f.Summary())
		}
	}

	if a.cfg.Narrate != nil {
		if text, err := a.cfg.Narrate.Explain(ctx, Brief{
			Target: a.cfg.Target, At: now, Forecast: f,
			GrantedFloor: adv.GrantedFloor, Clamped: adv.Clamped,
		}); err != nil {
			// Narration is a convenience. Its failure must never affect
			// the proposal, which has already been made above.
			a.cfg.Log.Warn("advisor: narration failed (proposal unaffected)", "err", err)
		} else {
			adv.Narrative = text
		}
	}

	a.mu.Lock()
	a.last = adv
	a.mu.Unlock()
	return adv
}

// Last returns the most recent advice.
func (a *Advisor) Last() Advice {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.last
}

func (a *Advisor) Stop(context.Context) error {
	a.once.Do(func() { close(a.stop) })
	a.wg.Wait()
	return nil
}
