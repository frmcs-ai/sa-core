// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned by a Store / Registry when a key/model is
// absent.
var ErrNotFound = errors.New("ai: not found")

// Store is the narrow key/value surface the intelligence substrate
// externalises its state through. In production it is backed by UDSF
// (so registry entries + closed-loop knowledge survive pod death); in
// tests it is an in-memory map. The substrate holds no authoritative
// state outside a Store.
type Store interface {
	Put(ctx context.Context, key string, value []byte) error
	Get(ctx context.Context, key string) ([]byte, error) // ErrNotFound if absent
	Delete(ctx context.Context, key string) error
}

// ModelStatus is the lifecycle state of a registered model.
type ModelStatus string

const (
	// StatusTraining — the MTLF is still training this model version.
	StatusTraining ModelStatus = "TRAINING"
	// StatusReady — the model is trained and servable for inference.
	StatusReady ModelStatus = "READY"
	// StatusRetired — superseded; kept for lineage, not served.
	StatusRetired ModelStatus = "RETIRED"
)

// Model is the registry entry for one trained model version. The model
// weights themselves are NOT here — they live behind ArtifactURI in an
// object store; this is metadata only, which is what keeps the registry
// (and every pod that reads it) stateless.
type Model struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Version     string             `json:"version"`
	Task        string             `json:"task"`        // e.g. an NWDAF analytics event: NF_LOAD, SLICE_LOAD_LEVEL
	Framework   string             `json:"framework"`   // e.g. onnx, torchscript, xgboost
	ArtifactURI string             `json:"artifactUri"` // object-store reference to the weights
	Metrics     map[string]float64 `json:"metrics,omitempty"`
	Status      ModelStatus        `json:"status"`
	CreatedAt   time.Time          `json:"createdAt"`

	// Baseline is the metric snapshot captured at training time. Drift
	// detection compares a live snapshot against it (see mlops.go). When
	// empty, Metrics is used as the baseline.
	Baseline map[string]float64 `json:"baseline,omitempty"`
	// Lineage is the model card: where this version came from. Nil for a
	// first-generation model.
	Lineage *Lineage `json:"lineage,omitempty"`
}

// Lineage is the provenance of a model version (a minimal model card).
type Lineage struct {
	// ParentVersion is the version this model was retrained from.
	ParentVersion string `json:"parentVersion,omitempty"`
	// TrainingDataRef points at the training dataset (e.g. an ADRF
	// dataset id) this version was trained on.
	TrainingDataRef string `json:"trainingDataRef,omitempty"`
	// Reason records why the retrain was triggered (e.g. "drift").
	Reason string `json:"reason,omitempty"`
	// TrainedAt is when training was initiated.
	TrainedAt time.Time `json:"trainedAt"`
}

// Ref is a lightweight (id, version) handle to a model.
type Ref struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// Ref returns the model's handle.
func (m Model) Reference() Ref { return Ref{ID: m.ID, Version: m.Version} }
