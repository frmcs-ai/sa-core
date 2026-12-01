// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned by GetRecord / DeleteRecord when the
// (realm, storage, recordID) triple does not name an existing record.
// HTTP handlers translate this to 404 with cause = RECORD_NOT_FOUND
// per TS 29.598 §6.1.3.3.3.1 Table 6.1.3.3.3.1-3.
var ErrNotFound = errors.New("store: record not found")

// ErrNotStarted is returned by record operations before Start has
// successfully run.
var ErrNotStarted = errors.New("store: backend not started")

// Meta carries the record's metadata fields per TS 29.598 §6.1.6.2.3
// plus the per-Block ContentType hint from §6.1.2.2. All fields are
// optional.
type Meta struct {
	// Tags maps tag names to value lists. Stored verbatim; the
	// RecordCollection search resource (Phase 2) will index on this.
	Tags map[string][]string

	// TTL is the absolute wall-clock expiry. Zero value = no expiry.
	// The Storage SHOULD remove the record after TTL passes; Valkey
	// does this natively via SET EX.
	TTL time.Time

	// SchemaID is the meta-schema identifier from §6.1.6.3.2. Stored
	// verbatim; meta-schema enforcement is Phase 2+.
	SchemaID string

	// ContentType is the advisory media-type hint carried in the
	// (single, Phase-1) Block.contentType field. Empty when the NF
	// didn't supply one; preserved verbatim across put/get.
	ContentType string
}

// Storage is the record-CRUD contract the UDSF HTTP handlers depend
// on. Implementations MUST be safe for concurrent use after Start.
type Storage interface {
	// PutRecord stores body and meta at (realm, storage, recordID),
	// creating or replacing as needed. Returns nil on success.
	PutRecord(ctx context.Context, realm, storage, recordID string, body []byte, meta Meta) error

	// GetRecord returns the stored body and meta. Returns ErrNotFound
	// if the record is absent.
	GetRecord(ctx context.Context, realm, storage, recordID string) (body []byte, meta Meta, err error)

	// DeleteRecord removes the record. Returns ErrNotFound if the
	// record was already absent — HTTP handlers translate this to a
	// 404 ProblemDetails for explicitness, even though stateless NFs
	// typically treat that as success.
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error

	// ListRecords returns every record body currently stored under
	// (realm, storage). Nudsf-DR has no bulk-read operation; this is an
	// OAM/observability surface (e.g. the core-console Charging view lists
	// the CHF's charging sessions + CDRs held here). Bounded by the impl.
	ListRecords(ctx context.Context, realm, storage string) ([]ListedRecord, error)
}

// ListedRecord is one record returned by ListRecords: its recordID and the
// stored body (metadata is elided — OAM callers want the payloads).
type ListedRecord struct {
	RecordID string
	Body     []byte
}
