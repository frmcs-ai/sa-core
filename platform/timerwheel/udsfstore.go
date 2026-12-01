// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import (
	"context"
	"errors"

	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSFStore adapts platform/state.Client to the Store interface.
//
// It lives here rather than in platform/state so the wheel keeps its
// narrow Store seam — the wheel is testable with a map, and nothing in
// its hot path knows what a UDSF is.
//
// Placing timer records in the UDSF spreads the durable-write load
// exactly the way the context load already spreads, which is the point.
//
// CORRECTION (docs/ARCHITECTURE-AUDIT.md, finding 2): an earlier version
// of this comment claimed a UE's timer records land on the same shard as
// its context, so "recovering a UE touches one shard". That is FALSE.
// Hash tagging co-locates records that share a RECORD ID, and the NFs do
// not agree on one: the AMF keys UE context by AMF_UE_NGAP_ID
// (nf/amf/internal/gmm/index.go), the UDM's UECM context by SUPI. A
// timer keyed by an SM-context ref shares a shard with neither.
//
// Nothing is broken by that — every access here is single-key — but the
// locality was asserted and never true, and a claim like that is how a
// later change comes to depend on something that was never there.
type UDSFStore struct{ Client *state.Client }

// NewUDSFStore wraps a started state.Client.
func NewUDSFStore(c *state.Client) *UDSFStore { return &UDSFStore{Client: c} }

// PutRecord implements Store.
func (u *UDSFStore) PutRecord(ctx context.Context, realm, storage, id string, body []byte) error {
	return u.Client.PutRecord(ctx, realm, storage, id, state.Record{
		Body:        body,
		ContentType: "application/json",
	})
}

// GetRecord implements Store. An absent record is (nil, nil): the
// caller asked whether a timer exists, and "no" is an answer.
func (u *UDSFStore) GetRecord(ctx context.Context, realm, storage, id string) ([]byte, error) {
	rec, err := u.Client.GetRecord(ctx, realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return rec.Body, nil
}

// DeleteRecord implements Store. Deleting an absent record succeeds —
// the wheel deletes on fire and on cancel, and those can race.
func (u *UDSFStore) DeleteRecord(ctx context.Context, realm, storage, id string) error {
	if err := u.Client.DeleteRecord(ctx, realm, storage, id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return nil
		}
		return err
	}
	return nil
}

// ListRecords implements Store, for Recover.
func (u *UDSFStore) ListRecords(ctx context.Context, realm, storage string) (map[string][]byte, error) {
	recs, err := u.Client.ListRecords(ctx, realm, storage)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(recs))
	for _, r := range recs {
		out[r.RecordID] = r.Body
	}
	return out, nil
}
