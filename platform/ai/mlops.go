// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// MLOps is the model-lifecycle layer over the Registry: drift detection
// against a model's training baseline, a retrain trigger, and the
// promote/retire version lifecycle. It is stateless — everything lives
// in the Registry's Store — so any pod runs it.
//
// This anchors its concepts to the Rel-19 NWDAF MTLF model lifecycle
// (TS 23.288 clause 6 / TS 29.520 Nnwdaf_MLModelProvision); the concrete
// drift/retrain policy is operator MLOps, not a normative procedure, so
// it is deliberately simple and pluggable.
type MLOps struct {
	Registry *Registry
	// Trainer kicks off (re)training. Optional — when nil, drift is
	// detected and reported but no retrain is triggered.
	Trainer Trainer
	// Now supplies the clock (injectable for tests); defaults to
	// time.Now when nil.
	Now func() time.Time
}

// Trainer initiates training of a new model version from a parent.
// A real implementation calls the MTLF (Nnwdaf_MLModelTraining); the
// default RegisterTrainer just registers a TRAINING placeholder version
// with lineage, which the MTLF later fills in and Promotes.
type Trainer interface {
	Retrain(ctx context.Context, parent Model, reason string) (Model, error)
}

func (o *MLOps) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now().UTC()
}

// DriftReport is the outcome of comparing a live metric snapshot against
// a model's training baseline.
type DriftReport struct {
	Drifted      bool    `json:"drifted"`
	Metric       string  `json:"metric,omitempty"` // the worst-drifting metric
	Baseline     float64 `json:"baseline"`
	Observed     float64 `json:"observed"`
	RelDeviation float64 `json:"relDeviation"` // |observed-baseline| / max(|baseline|, eps)
	Threshold    float64 `json:"threshold"`
}

// DetectDrift compares an observed metric snapshot against a baseline
// and reports the worst relative deviation across the shared metrics.
// Drifted is true when that deviation meets/exceeds threshold. Metrics
// present on only one side are ignored (nothing to compare).
func DetectDrift(baseline, observed map[string]float64, threshold float64) DriftReport {
	const eps = 1e-9
	worst := DriftReport{Threshold: threshold}
	for k, b := range baseline {
		o, ok := observed[k]
		if !ok {
			continue
		}
		dev := math.Abs(o-b) / math.Max(math.Abs(b), eps)
		if dev > worst.RelDeviation {
			worst.Metric, worst.Baseline, worst.Observed, worst.RelDeviation = k, b, o, dev
		}
	}
	worst.Drifted = worst.Metric != "" && worst.RelDeviation >= threshold
	return worst
}

// Evaluate runs drift detection for a task's served model against a live
// metric snapshot and, on drift (with a Trainer wired), triggers a
// retrain. Returns the report and — when a retrain fired — a handle to
// the new (TRAINING) model version.
func (o *MLOps) Evaluate(ctx context.Context, task string, observed map[string]float64, threshold float64) (DriftReport, *Ref, error) {
	served, err := readyModel(ctx, o.Registry, task)
	if err != nil {
		return DriftReport{}, nil, err
	}
	baseline := served.Baseline
	if len(baseline) == 0 {
		baseline = served.Metrics
	}
	report := DetectDrift(baseline, observed, threshold)
	if !report.Drifted || o.Trainer == nil {
		return report, nil, nil
	}
	next, err := o.Trainer.Retrain(ctx, served, "drift:"+report.Metric)
	if err != nil {
		return report, nil, fmt.Errorf("ai: retrain: %w", err)
	}
	ref := next.Reference()
	return report, &ref, nil
}

// Promote marks a model READY and retires any other READY model for the
// same task, so exactly one version serves a task at a time (the
// selection invariant the ControlLoop / inference path relies on).
func (o *MLOps) Promote(ctx context.Context, id string) (Model, error) {
	m, err := o.Registry.Get(ctx, id)
	if err != nil {
		return Model{}, err
	}
	models, err := o.Registry.List(ctx)
	if err != nil {
		return Model{}, err
	}
	for _, other := range models {
		if other.ID != m.ID && other.Task == m.Task && other.Status == StatusReady {
			other.Status = StatusRetired
			if err := o.Registry.Register(ctx, other); err != nil {
				return Model{}, err
			}
		}
	}
	m.Status = StatusReady
	if err := o.Registry.Register(ctx, m); err != nil {
		return Model{}, err
	}
	return m, nil
}

// RegisterTrainer is the default Trainer: it registers a new TRAINING
// model version cloned from the parent (carrying the parent's metrics
// forward as the new baseline + lineage), for the MTLF to fill in and
// Promote once training completes. reg is where the placeholder lands.
type RegisterTrainer struct {
	Registry *Registry
	Now      func() time.Time
}

// Retrain implements Trainer.
func (t RegisterTrainer) Retrain(ctx context.Context, parent Model, reason string) (Model, error) {
	now := time.Now().UTC()
	if t.Now != nil {
		now = t.Now()
	}
	next := incrementVersion(parent.Version)
	m := Model{
		ID:        parent.Name + "@" + next,
		Name:      parent.Name,
		Version:   next,
		Task:      parent.Task,
		Framework: parent.Framework,
		Status:    StatusTraining,
		CreatedAt: now,
		Baseline:  parent.Metrics, // the level the new version must beat
		Lineage: &Lineage{
			ParentVersion: parent.Version,
			Reason:        reason,
			TrainedAt:     now,
		},
	}
	if err := t.Registry.Register(ctx, m); err != nil {
		return Model{}, err
	}
	return m, nil
}

// readyModel returns the served (READY, highest version) model for a
// task — the same selection the ControlLoop uses.
func readyModel(ctx context.Context, r *Registry, task string) (Model, error) {
	models, err := r.List(ctx)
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

// incrementVersion bumps the trailing integer segment of a version
// string ("1.0.0" → "1.0.1", "7" → "8", "" → "1"). Uniqueness — not
// ordering — is what matters, since Promote enforces a single READY
// version per task.
func incrementVersion(v string) string {
	if v == "" {
		return "1"
	}
	i := strings.LastIndexByte(v, '.')
	head, tail := "", v
	if i >= 0 {
		head, tail = v[:i+1], v[i+1:]
	}
	n, err := strconv.Atoi(tail)
	if err != nil {
		return v + ".1"
	}
	return head + strconv.Itoa(n+1)
}
