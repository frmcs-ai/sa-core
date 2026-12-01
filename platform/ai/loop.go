// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Observation is the Monitor input of one closed-loop iteration: a
// named metric snapshot for a target (a slice, an NF, a UE group),
// typically sourced from NWDAF analytics / the ADRF.
type Observation struct {
	Target   string             `json:"target"`
	Task     string             `json:"task"` // selects the model (matches Model.Task)
	Features map[string]float64 `json:"features"`
	At       time.Time          `json:"at"`
}

// Decision is the Plan output: the action the loop recommends, with the
// inference that justified it. It is advisory — the Actuator executes.
type Decision struct {
	Target    string    `json:"target"`
	Task      string    `json:"task"`
	Action    string    `json:"action"`
	Score     float64   `json:"score"`
	ModelID   string    `json:"modelId"`
	Version   string    `json:"version"`
	Rationale string    `json:"rationale"`
	At        time.Time `json:"at"`
}

// Actuator is the Execute stage: it applies a Decision to the network
// (e.g. scale a slice, adjust a QoS target, raise an alarm). Left to
// the caller; the loop never mutates the network itself.
type Actuator interface {
	Apply(ctx context.Context, d Decision) error
}

// Policy is the Plan rule: given an inference Output it returns the
// action string and a rationale. A trivial threshold policy is provided
// by ThresholdPolicy; richer intent-driven policies implement this.
type Policy interface {
	Decide(o Output) (action, rationale string)
}

// ThresholdPolicy fires HighAction when the score is at/above Threshold,
// else LowAction. It is the minimal closed-loop plan.
type ThresholdPolicy struct {
	Threshold  float64
	HighAction string
	LowAction  string
}

// Decide implements Policy.
func (p ThresholdPolicy) Decide(o Output) (string, string) {
	if o.Score >= p.Threshold {
		return p.HighAction, fmt.Sprintf("score %.3f >= threshold %.3f", o.Score, p.Threshold)
	}
	return p.LowAction, fmt.Sprintf("score %.3f < threshold %.3f", o.Score, p.Threshold)
}

// ControlLoop is a stateless MAPE-K primitive:
//
//	Monitor   — the caller supplies an Observation.
//	Analyse   — infer against the Task's registered model (Engine).
//	Plan      — a Policy turns the inference into an action (Decision).
//	Execute   — an optional Actuator applies it.
//	Knowledge — the Decision is appended to the externalised knowledge
//	            log in the Store, so the loop's history survives pod death.
//
// The loop holds no in-memory state: registry, engine and knowledge are
// all externalised. selectModel picks the Task's model (highest version
// among READY models for that Task).
type ControlLoop struct {
	Registry *Registry
	Engine   Engine
	Policy   Policy
	Actuator Actuator // optional
	Store    Store    // for the knowledge log; optional
}

// RunOnce executes one Monitor→Analyse→Plan→Execute→Knowledge cycle.
func (l *ControlLoop) RunOnce(ctx context.Context, obs Observation) (Decision, error) {
	if l.Registry == nil || l.Engine == nil || l.Policy == nil {
		return Decision{}, errors.New("ai: ControlLoop requires Registry, Engine and Policy")
	}
	m, err := l.selectModel(ctx, obs.Task)
	if err != nil {
		return Decision{}, err
	}
	out, err := l.Engine.Infer(ctx, m, Input{Features: obs.Features})
	if err != nil {
		return Decision{}, fmt.Errorf("ai: inference: %w", err)
	}
	action, rationale := l.Policy.Decide(out)
	d := Decision{
		Target:    obs.Target,
		Task:      obs.Task,
		Action:    action,
		Score:     out.Score,
		ModelID:   out.ModelID,
		Version:   out.Version,
		Rationale: rationale,
		At:        obs.At,
	}
	if l.Actuator != nil {
		if err := l.Actuator.Apply(ctx, d); err != nil {
			return d, fmt.Errorf("ai: actuate: %w", err)
		}
	}
	if l.Store != nil {
		if err := l.appendKnowledge(ctx, d); err != nil {
			return d, fmt.Errorf("ai: knowledge: %w", err)
		}
	}
	return d, nil
}

// selectModel returns the servable model for a Task — the highest
// Version among READY models whose Task matches.
func (l *ControlLoop) selectModel(ctx context.Context, task string) (Model, error) {
	models, err := l.Registry.List(ctx)
	if err != nil {
		return Model{}, err
	}
	var best Model
	found := false
	for _, m := range models {
		if m.Task != task || m.Status != StatusReady {
			continue
		}
		if !found || m.Version > best.Version {
			best, found = m, true
		}
	}
	if !found {
		return Model{}, fmt.Errorf("ai: no READY model for task %q: %w", task, ErrNotFound)
	}
	return best, nil
}

// knowledgeKey scopes the knowledge log per target so concurrent loops
// on different targets don't clobber each other's history.
func knowledgeKey(target string) string { return "knowledge/" + target }

func (l *ControlLoop) appendKnowledge(ctx context.Context, d Decision) error {
	var log []Decision
	raw, err := l.Store.Get(ctx, knowledgeKey(d.Target))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err == nil {
		if uerr := json.Unmarshal(raw, &log); uerr != nil {
			return fmt.Errorf("ai: decode knowledge: %w", uerr)
		}
	}
	log = append(log, d)
	// Keep the log bounded — the last 100 decisions per target.
	if len(log) > 100 {
		log = log[len(log)-100:]
	}
	enc, err := json.Marshal(log)
	if err != nil {
		return fmt.Errorf("ai: encode knowledge: %w", err)
	}
	return l.Store.Put(ctx, knowledgeKey(d.Target), enc)
}
