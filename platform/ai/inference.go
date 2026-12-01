// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"sort"
)

// Input is one inference request: a named feature vector (the shape the
// NWDAF/analytics pipeline already produces) plus optional opaque bytes
// for models that take raw tensors.
type Input struct {
	Features map[string]float64 `json:"features,omitempty"`
	Raw      []byte             `json:"raw,omitempty"`
}

// Output is one inference result. Score is the model's primary scalar
// (probability, predicted load, anomaly score, …); Label is an optional
// categorical result; Extra carries any additional named outputs.
type Output struct {
	ModelID string             `json:"modelId"`
	Version string             `json:"version"`
	Score   float64            `json:"score"`
	Label   string             `json:"label,omitempty"`
	Extra   map[string]float64 `json:"extra,omitempty"`
}

// Engine serves inference against a registered model. It is stateless:
// a call is a pure function of (model, input). A production engine
// loads the artifact named by Model.ArtifactURI (ONNX/torch/…) — the
// interface is identical, so swapping in a real runtime does not touch
// callers.
type Engine interface {
	Infer(ctx context.Context, m Model, in Input) (Output, error)
}

// DeterministicEngine is the default forward-looking stub: it produces
// a reproducible Score in [0,1] derived from the model identity + the
// input features, so the AI plane is exercisable end-to-end (and its
// closed loop is testable) without a model runtime. It is NOT a real
// predictor — it stands in for one behind the real Engine interface.
type DeterministicEngine struct{}

// Infer implements Engine.
func (DeterministicEngine) Infer(_ context.Context, m Model, in Input) (Output, error) {
	if m.Status == StatusRetired {
		return Output{}, errors.New("ai: model is retired")
	}
	h := sha256.New()
	h.Write([]byte(m.ID))
	h.Write([]byte(m.Version))
	// Fold features in a deterministic (sorted) order.
	keys := make([]string, 0, len(in.Features))
	for k := range in.Features {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buf [8]byte
	for _, k := range keys {
		h.Write([]byte(k))
		binary.BigEndian.PutUint64(buf[:], math.Float64bits(in.Features[k]))
		h.Write(buf[:])
	}
	h.Write(in.Raw)
	sum := h.Sum(nil)
	score := float64(binary.BigEndian.Uint32(sum[:4])) / float64(^uint32(0))
	return Output{ModelID: m.ID, Version: m.Version, Score: score}, nil
}
