// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// Registry is the stateless model registry. It composes over a Store,
// so all registry state (each model + the index of model IDs) lives in
// the externalised tier — no authoritative in-memory catalogue. Safe
// for concurrent readers; concurrent index writers should be
// serialised by the caller (the NAIF drives it from single SBI
// requests, and the index write is last-writer-wins).
type Registry struct {
	store Store
}

// NewRegistry constructs a Registry over the given Store.
func NewRegistry(store Store) *Registry { return &Registry{store: store} }

// Store returns the underlying Store, so a ControlLoop can externalise
// its knowledge log through the same tier as the registry.
func (r *Registry) Store() Store { return r.store }

// keys: one record per model, plus a single index record listing IDs.
func modelKey(id string) string { return "model/" + id }

const indexKey = "model-index"

// Register stores (or replaces) a model and adds it to the index.
func (r *Registry) Register(ctx context.Context, m Model) error {
	if m.ID == "" {
		return errors.New("ai: model ID is required")
	}
	if m.Task == "" {
		return errors.New("ai: model Task is required")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("ai: encode model: %w", err)
	}
	if err := r.store.Put(ctx, modelKey(m.ID), raw); err != nil {
		return err
	}
	return r.indexAdd(ctx, m.ID)
}

// Get returns a model by ID, or ErrNotFound.
func (r *Registry) Get(ctx context.Context, id string) (Model, error) {
	raw, err := r.store.Get(ctx, modelKey(id))
	if err != nil {
		return Model{}, err
	}
	var m Model
	if err := json.Unmarshal(raw, &m); err != nil {
		return Model{}, fmt.Errorf("ai: decode model: %w", err)
	}
	return m, nil
}

// List returns all registered models, sorted by ID.
func (r *Registry) List(ctx context.Context) ([]Model, error) {
	ids, err := r.index(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Model, 0, len(ids))
	for _, id := range ids {
		m, err := r.Get(ctx, id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue // index/record skew — tolerate a stale index entry
			}
			return nil, err
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Deregister removes a model and its index entry.
func (r *Registry) Deregister(ctx context.Context, id string) error {
	if _, err := r.store.Get(ctx, modelKey(id)); err != nil {
		return err // ErrNotFound propagates
	}
	if err := r.store.Delete(ctx, modelKey(id)); err != nil {
		return err
	}
	return r.indexRemove(ctx, id)
}

// --- index maintenance ---

func (r *Registry) index(ctx context.Context) ([]string, error) {
	raw, err := r.store.Get(ctx, indexKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil, fmt.Errorf("ai: decode model index: %w", err)
	}
	return ids, nil
}

func (r *Registry) indexAdd(ctx context.Context, id string) error {
	ids, err := r.index(ctx)
	if err != nil {
		return err
	}
	for _, existing := range ids {
		if existing == id {
			return nil
		}
	}
	ids = append(ids, id)
	return r.putIndex(ctx, ids)
}

func (r *Registry) indexRemove(ctx context.Context, id string) error {
	ids, err := r.index(ctx)
	if err != nil {
		return err
	}
	out := ids[:0]
	for _, existing := range ids {
		if existing != id {
			out = append(out, existing)
		}
	}
	return r.putIndex(ctx, out)
}

func (r *Registry) putIndex(ctx context.Context, ids []string) error {
	raw, err := json.Marshal(ids)
	if err != nil {
		return fmt.Errorf("ai: encode model index: %w", err)
	}
	return r.store.Put(ctx, indexKey, raw)
}
