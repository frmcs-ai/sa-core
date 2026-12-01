// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package store is the UDSF's record-storage layer.
//
// Exposes a Storage interface (PutRecord / GetRecord / DeleteRecord)
// over which the HTTP handlers in nf/udsf/internal/server dispatch.
// The only production implementation is Valkey-backed.
//
// Per the implementation contract, Valkey is the engine and there is
// no second backend. Tests in dependent packages provide their own
// in-memory mocks of Storage; this package intentionally does NOT
// expose an "in-memory fallback" implementation — that would invite
// the kind of divergent code path the plan forbids.
package store
