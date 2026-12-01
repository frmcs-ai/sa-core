// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package client

import (
	"context"
	"errors"
	"fmt"

	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSFContext implements server.UECMStore against the UDSF instead of
// the UDR.
//
// # WHY THIS EXISTS — the hardest blocker at 500M
//
// The AMF/SMSF serving-registration context is UE CONTEXT: created at
// registration, deleted at deregistration, rewritten on every mobility
// or periodic registration. Routing it through the UDR put a Postgres
// write transaction on the registration path.
//
// At 500M subscribers that is arithmetic, not opinion. ~350M registered
// UEs against the 3GPP default periodic-registration timer T3512 (54
// minutes) is ~108,000 registrations per second at steady state, before
// any mobility or any recovery storm — 108,000 write transactions per
// second against a single relational primary. No instance size reaches
// that, because the limit is the single-writer design and not the
// hardware.
//
// The data never needed to be relational. The UDR schema stores it as
// "one opaque JSONB doc per SUPI" — which is precisely what the UDSF is
// for (TS 23.501 §6.2.16), and the UDSF store is sharded by SUPI, so
// the same write rate divides across shards instead of converging on
// one node.
//
// Moving it also separates the two stores by ACCESS PATTERN rather than
// by data shape, which is the actual design principle:
//
//	UDR   provisioned subscription data — read-mostly, changes on
//	      provisioning, cacheable, shardable by SUPI range
//	UDSF  UE context — write-per-procedure, ephemeral, already sharded
//
// The UECM handlers are untouched: UECMStore is the seam, and this is
// simply a different implementation of it. Any UDM replica still
// answers "which AMF serves this UE?" because the UDSF is shared — the
// only reason the context was centralised in the first place.
//
// See docs/ARCHITECTURE-AT-500M.md §3.1.
type UDSFContext struct {
	st    *state.Client
	realm string
}

// UDSF realm/storage names.
//
// The record ID is the SUPI verbatim, which is what a UECM lookup has
// and what keeps this NF's own per-UE records together under hash
// tagging. It does NOT co-locate them with the AMF's UE context: the
// AMF keys that by AMF_UE_NGAP_ID, because at NGAP dispatch time it has
// no SUPI yet. See docs/ARCHITECTURE-AUDIT.md finding 2 — an earlier
// comment here claimed otherwise.
const (
	uecmRealm       = "5gc"
	storageAMFCtx   = "udm-amf-context"
	storageSMSFCtx  = "udm-smsf-context"
	uecmContentType = "application/json"
)

// NewUDSFContext binds the UECM store to the UDSF.
func NewUDSFContext(st *state.Client) *UDSFContext {
	return &UDSFContext{st: st, realm: uecmRealm}
}

func (u *UDSFContext) get(ctx context.Context, storage, supi string) ([]byte, error) {
	if u == nil || u.st == nil {
		return nil, errors.New("udm: UDSF context store not configured")
	}
	rec, err := u.st.GetRecord(ctx, u.realm, storage, supi)
	if err != nil {
		// Preserve the UECMStore contract used by both the UDR and UDSF
		// adapters: absence is client.ErrNotFound. The handler treats it
		// as first registration on PUT and CONTEXT_NOT_FOUND on GET/PATCH;
		// returning nil, nil here would incorrectly turn an absent GET
		// into an empty 200 response.
		if errors.Is(err, state.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("udm: udsf get %s/%s: %w", storage, supi, err)
	}
	return rec.Body, nil
}

func (u *UDSFContext) put(ctx context.Context, storage, supi string, raw []byte) error {
	if u == nil || u.st == nil {
		return errors.New("udm: UDSF context store not configured")
	}
	if err := u.st.PutRecord(ctx, u.realm, storage, supi, state.Record{
		Body:        raw,
		ContentType: uecmContentType,
	}); err != nil {
		return fmt.Errorf("udm: udsf put %s/%s: %w", storage, supi, err)
	}
	return nil
}

func (u *UDSFContext) del(ctx context.Context, storage, supi string) error {
	if u == nil || u.st == nil {
		return errors.New("udm: UDSF context store not configured")
	}
	if err := u.st.DeleteRecord(ctx, u.realm, storage, supi); err != nil {
		// Deleting an absent context is success: deregistration is
		// idempotent and a retried DeleteAmfContext must not fail.
		if errors.Is(err, state.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("udm: udsf delete %s/%s: %w", storage, supi, err)
	}
	return nil
}

// GetAmfContext implements server.UECMStore.
func (u *UDSFContext) GetAmfContext(ctx context.Context, supi string) ([]byte, error) {
	return u.get(ctx, storageAMFCtx, supi)
}

// PutAmfContext implements server.UECMStore.
func (u *UDSFContext) PutAmfContext(ctx context.Context, supi string, raw []byte) error {
	return u.put(ctx, storageAMFCtx, supi, raw)
}

// DeleteAmfContext implements server.UECMStore.
func (u *UDSFContext) DeleteAmfContext(ctx context.Context, supi string) error {
	return u.del(ctx, storageAMFCtx, supi)
}

// GetSmsfContext implements server.UECMStore.
func (u *UDSFContext) GetSmsfContext(ctx context.Context, supi string) ([]byte, error) {
	return u.get(ctx, storageSMSFCtx, supi)
}

// PutSmsfContext implements server.UECMStore.
func (u *UDSFContext) PutSmsfContext(ctx context.Context, supi string, raw []byte) error {
	return u.put(ctx, storageSMSFCtx, supi, raw)
}

// DeleteSmsfContext implements server.UECMStore.
func (u *UDSFContext) DeleteSmsfContext(ctx context.Context, supi string) error {
	return u.del(ctx, storageSMSFCtx, supi)
}
