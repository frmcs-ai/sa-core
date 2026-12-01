// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package store adapts the shared UDSF client (platform/state) to the
// platform/ai.Store key/value surface, so the NAIF's model registry and
// closed-loop knowledge live in UDSF (realm=naif) — keeping the AI
// plane stateless like every other NF.
package store

import (
	"context"
	"errors"
	"strings"

	"github.com/makemytechnology/mmt-studio-core/platform/ai"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF realm/storage for the intelligence plane.
const (
	realm   = "naif"
	storage = "ai"
)

// stateClient is the narrow platform/state surface the adapter needs.
type stateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// UDSF is a platform/ai.Store backed by UDSF.
type UDSF struct {
	st stateClient
}

// New wraps a state client as an ai.Store.
func New(st stateClient) *UDSF { return &UDSF{st: st} }

// sanitize maps an ai.Store key (which may contain '/') onto a valid
// UDSF recordID path segment.
func sanitize(key string) string { return strings.ReplaceAll(key, "/", "_") }

// Put implements ai.Store.
func (u *UDSF) Put(ctx context.Context, key string, value []byte) error {
	return u.st.PutRecord(ctx, realm, storage, sanitize(key), state.Record{
		Body:        value,
		ContentType: "application/json",
	})
}

// Get implements ai.Store, translating a missing record to ai.ErrNotFound.
func (u *UDSF) Get(ctx context.Context, key string) ([]byte, error) {
	rec, err := u.st.GetRecord(ctx, realm, storage, sanitize(key))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return nil, ai.ErrNotFound
		}
		return nil, err
	}
	return rec.Body, nil
}

// Delete implements ai.Store.
func (u *UDSF) Delete(ctx context.Context, key string) error {
	err := u.st.DeleteRecord(ctx, realm, storage, sanitize(key))
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		return err
	}
	return nil
}
