// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UEIndex is the SUPI→NGAP-identity mapping the AMF persists so the
// SBI side (Namf_Communication) can resolve a UE's live association
// from the SUPI alone (ueContextId in TS 29.518 §6.1.3.5.2). Stored
// in UDSF at realm=amf storage=supi-index recordID=<supi> so any AMF
// replica can read it after failover.
type UEIndex struct {
	AMFUENGAPID int64 `json:"amfUeNgapId"`
	RANUENGAPID int64 `json:"ranUeNgapId"`
	// GNBGlobalIDHex is the UE's serving gNB at index-write time — the
	// SBI side's routing hint for cross-pod N2 forwarding (the pod
	// owning that gNB's association delivers the downlink; see
	// ngap/forward.go — implementation architecture, not 3GPP). May be
	// briefly stale after mobility; the delivery path degrades to the
	// paging fallback, never misroutes NAS.
	GNBGlobalIDHex string `json:"gnbGlobalIdHex,omitempty"`
}

const supiIndexStorage = "supi-index"

// RecordGetter is the narrow read surface of platform/state.Client the
// SUPI-index/UECtx resolvers need. Satisfied by *state.Client; SBI
// handler tests fake it without a UDSF.
type RecordGetter interface {
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
}

// WriteSUPIIndex upserts the SUPI→UEIndex record.
func WriteSUPIIndex(ctx context.Context, st *state.Client, supi string, idx UEIndex) error {
	body, err := json.Marshal(idx)
	if err != nil {
		return fmt.Errorf("gmm: encode SUPI index: %w", err)
	}
	return st.PutRecord(ctx, "amf", supiIndexStorage, supi, state.Record{
		Body:        body,
		ContentType: "application/json",
	})
}

// ReadSUPIIndex resolves a SUPI to its UEIndex. Returns
// state.ErrNotFound if the UE is unknown.
func ReadSUPIIndex(ctx context.Context, st RecordGetter, supi string) (UEIndex, error) {
	rec, err := st.GetRecord(ctx, "amf", supiIndexStorage, supi)
	if err != nil {
		return UEIndex{}, err
	}
	var idx UEIndex
	if err := json.Unmarshal(rec.Body, &idx); err != nil {
		return UEIndex{}, fmt.Errorf("gmm: decode SUPI index: %w", err)
	}
	return idx, nil
}

// LoadUECtx reads and decodes a UE context by AMF_UE_NGAP_ID.
func LoadUECtx(ctx context.Context, st RecordGetter, amfUeNgapID int64) (*UECtx, error) {
	rec, err := st.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return nil, err
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return nil, err
	}
	// BACKFILL THE ID FROM THE KEY. The persistent dispatcher's initial
	// context is UECtx{State: Unknown} -- AMFUENGAPID zero from birth --
	// and every transition copies fields forward explicitly, so the
	// body's amfUeNgapId stayed 0 on EVERY live UE while the record KEY
	// carried the real one. Invisible until SERVICE REQUEST became the
	// first path to read the field from a TMSI-resolved context:
	// 2000 of 2000 SRs failed "gmm: amfUeNgapID is zero" (SUT-11, now
	// root-caused). The key is authoritative -- it is what this record
	// was fetched BY -- so repairing here covers every reader and every
	// already-persisted context, which a constructor-only fix would not.
	if u.AMFUENGAPID == 0 {
		u.AMFUENGAPID = amfUeNgapID
	}
	return u, nil
}

// DeleteSUPIIndex removes the SUPI→UE index entry at deregistration.
// Idempotent — a missing record is success.
func DeleteSUPIIndex(ctx context.Context, st *state.Client, supi string) error {
	err := st.DeleteRecord(ctx, "amf", supiIndexStorage, supi)
	if err != nil && errors.Is(err, state.ErrNotFound) {
		return nil
	}
	return err
}

// tmsiIndexStorage holds the 5G-TMSI→UEIndex mapping written when a
// 5G-GUTI becomes valid (Registration Complete; CUC-driven GUTI
// reallocation). A CM-IDLE UE answering a page identifies itself only
// by its 5G-S-TMSI inside the SERVICE REQUEST carried in an
// InitialUEMessage (TS 24.501 §5.6.1.2, TS 38.413 §8.6.1) — no
// AMF-UE-NGAP-ID exists on that leg, so this index is the only way a
// (possibly different) AMF replica can find the UE context.
//
// Stale entries are tolerated by construction: ResolveUEByTMSI
// validates the pointed-at UECtx (REGISTERED + the TMSI still one of
// the UE's valid GUTIs), so index records left behind by an implicit
// de-registration or a GUTI change are rejected rather than deleted
// eagerly.
const tmsiIndexStorage = "tmsi-index"

// WriteTMSIIndex upserts the 5G-TMSI→UEIndex record. tmsiHex is the
// lower-case hex of the 4-byte 5G-TMSI.
func WriteTMSIIndex(ctx context.Context, st *state.Client, tmsiHex string, idx UEIndex) error {
	body, err := json.Marshal(idx)
	if err != nil {
		return fmt.Errorf("gmm: encode TMSI index: %w", err)
	}
	return st.PutRecord(ctx, "amf", tmsiIndexStorage, tmsiHex, state.Record{
		Body:        body,
		ContentType: "application/json",
	})
}

// ResolveUEByTMSI maps a 4-byte 5G-TMSI (hex) to the UE context it
// belongs to, validating the index entry against the authoritative
// UECtx: the UE must be REGISTERED and the TMSI must still be one of
// its valid 5G-GUTIs — the current one, or the pending one while a
// GUTI-reallocating configuration update is unconfirmed ("the old and
// the new 5G-GUTI shall be considered as valid", TS 24.501 §5.4.4.6
// case b.1). Returns state.ErrNotFound for unknown/stale entries.
func ResolveUEByTMSI(ctx context.Context, st *state.Client, tmsiHex string) (*UECtx, error) {
	rec, err := st.GetRecord(ctx, "amf", tmsiIndexStorage, tmsiHex)
	if err != nil {
		return nil, err
	}
	var idx UEIndex
	if err := json.Unmarshal(rec.Body, &idx); err != nil {
		return nil, fmt.Errorf("gmm: decode TMSI index: %w", err)
	}
	u, err := LoadUECtx(ctx, st, idx.AMFUENGAPID)
	if err != nil {
		return nil, err
	}
	if u.State != UEStateRegistered {
		return nil, state.ErrNotFound
	}
	if fmt.Sprintf("%x", u.GUTITMSI) != tmsiHex &&
		fmt.Sprintf("%x", u.PendingGUTITMSI) != tmsiHex {
		return nil, state.ErrNotFound // stale index entry
	}
	return u, nil
}

// UEPagingInfo is the subset of a UE context needed to reach an idle
// UE: the 5G-TMSI it was assigned, the RAN node it last attached
// through, and whether that node is a non-3GPP interworking node —
// which flips the reachability procedure from NGAP Paging (TS 24.501
// §5.6.2) to NOTIFICATION (§5.6.3).
type UEPagingInfo struct {
	FiveGTMSI      []byte
	GNBGlobalIDHex string
	State          UEState
	NonThreeGPP    bool
}

// LoadUEPagingInfo reads the UE context record and extracts the
// paging identity. Used by the Namf_Communication handler when an
// N1N2 transfer targets a UE with no live association (idle).
func LoadUEPagingInfo(ctx context.Context, st *state.Client, amfUeNgapID int64) (UEPagingInfo, error) {
	rec, err := st.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return UEPagingInfo{}, err
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return UEPagingInfo{}, err
	}
	return UEPagingInfo{
		FiveGTMSI:      u.GUTITMSI,
		GNBGlobalIDHex: u.GNBGlobalIDHex,
		State:          u.State,
		NonThreeGPP:    u.NonThreeGPPAccess,
	}, nil
}
