// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package store is the NRF's Postgres-backed NFProfile registry.
//
// NF profiles are operational metadata (not UE / session state), so
// they live in the NRF's own Postgres table rather than UDSF — same
// rationale as UDR housing subscriber data in Postgres while UE
// session context lives in UDSF.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
)

// ErrNotFound is returned by Get / Delete / Patch when no NF profile
// exists for the given NfInstanceId.
var ErrNotFound = errors.New("store: NF profile not found")

// ErrNotStarted is returned by every method before pool.Start.
var ErrNotStarted = errors.New("store: pool not started")

// Postgres implements the registry against a *db.Pool.
type Postgres struct {
	pool *db.Pool
}

// NewPostgres wires the store to the supplied pool. The pool is
// expected to be Started by the App's lifecycle.Manager.
func NewPostgres(pool *db.Pool) *Postgres { return &Postgres{pool: pool} }

// Put creates or fully replaces an NFProfile. Returns true if the
// row was newly created (PUT semantics — 201 vs 200).
func (s *Postgres) Put(ctx context.Context, p *gen.NFProfile) (created bool, err error) {
	pool := s.pool.Pool()
	if pool == nil {
		return false, ErrNotStarted
	}
	// NfInstanceId is openapi_types.UUID — an alias for [16]byte.
	id := uuid.UUID(p.NfInstanceId)
	if id == uuid.Nil {
		return false, fmt.Errorf("store: nil nfInstanceId")
	}
	plmn, _ := json.Marshal(p.PlmnList)
	snssais, _ := json.Marshal(p.SNssais)
	nsi, _ := json.Marshal(p.NsiList)
	ipv4, _ := json.Marshal(p.Ipv4Addresses)
	ipv6, _ := json.Marshal(p.Ipv6Addresses)
	services, _ := json.Marshal(p.NfServices)
	custom, _ := json.Marshal(p.CustomInfo)

	now := time.Now().UTC()

	const q = `
INSERT INTO nf_profile (
    nf_instance_id, nf_type, nf_status,
    heart_beat_timer,
    plmn_list, s_nssais, nsi_list,
    fqdn, ipv4_addresses, ipv6_addresses,
    capacity, load, priority,
    nf_services, custom_info,
    registered_at, last_heartbeat_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16)
ON CONFLICT (nf_instance_id) DO UPDATE SET
    nf_type           = EXCLUDED.nf_type,
    nf_status         = EXCLUDED.nf_status,
    heart_beat_timer  = EXCLUDED.heart_beat_timer,
    plmn_list         = EXCLUDED.plmn_list,
    s_nssais          = EXCLUDED.s_nssais,
    nsi_list          = EXCLUDED.nsi_list,
    fqdn              = EXCLUDED.fqdn,
    ipv4_addresses    = EXCLUDED.ipv4_addresses,
    ipv6_addresses    = EXCLUDED.ipv6_addresses,
    capacity          = EXCLUDED.capacity,
    load              = EXCLUDED.load,
    priority          = EXCLUDED.priority,
    nf_services       = EXCLUDED.nf_services,
    custom_info       = EXCLUDED.custom_info,
    last_heartbeat_at = $16
RETURNING (xmax = 0) AS inserted`
	if err := pool.QueryRow(ctx, q,
		id, string(p.NfType), string(p.NfStatus),
		p.HeartBeatTimer,
		plmn, snssais, nsi,
		p.Fqdn, ipv4, ipv6,
		p.Capacity, p.Load, p.Priority,
		services, custom,
		now,
	).Scan(&created); err != nil {
		return false, fmt.Errorf("store: put %s: %w", id, err)
	}
	return created, nil
}

// Get returns the NFProfile for the given UUID, or ErrNotFound.
func (s *Postgres) Get(ctx context.Context, id uuid.UUID) (*gen.NFProfile, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	const q = `
SELECT nf_type, nf_status, heart_beat_timer,
       plmn_list, s_nssais, nsi_list,
       fqdn, ipv4_addresses, ipv6_addresses,
       capacity, load, priority,
       nf_services, custom_info
FROM nf_profile
WHERE nf_instance_id = $1`
	row := pool.QueryRow(ctx, q, id)
	return scanProfile(id, row)
}

// Delete removes the profile. Returns ErrNotFound if it didn't exist.
func (s *Postgres) Delete(ctx context.Context, id uuid.UUID) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	tag, err := pool.Exec(ctx, `DELETE FROM nf_profile WHERE nf_instance_id = $1`, id)
	if err != nil {
		return fmt.Errorf("store: delete %s: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Heartbeat bumps last_heartbeat_at and — TS 29.510 §6.1.6.3.7, an NF
// "comes out of 'SUSPENDED' state" when it proves liveness — revives
// a SUSPENDED profile back to REGISTERED. Other statuses (e.g.
// UNDISCOVERABLE, set deliberately by the NF) are left untouched.
// Returns the granted heart-beat interval (for supervision re-arm)
// and whether the profile was revived. ErrNotFound if missing.
func (s *Postgres) Heartbeat(ctx context.Context, id uuid.UUID) (intervalSeconds *int, revived bool, err error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, false, ErrNotStarted
	}
	const q = `
WITH old AS (
    SELECT nf_status FROM nf_profile WHERE nf_instance_id = $1 FOR UPDATE
)
UPDATE nf_profile p
SET last_heartbeat_at = NOW(),
    nf_status = CASE WHEN old.nf_status = 'SUSPENDED' THEN 'REGISTERED' ELSE old.nf_status END
FROM old
WHERE p.nf_instance_id = $1
RETURNING p.heart_beat_timer, old.nf_status = 'SUSPENDED'`
	if err := pool.QueryRow(ctx, q, id).Scan(&intervalSeconds, &revived); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, ErrNotFound
		}
		return nil, false, fmt.Errorf("store: heartbeat %s: %w", id, err)
	}
	return intervalSeconds, revived, nil
}

// SuspendIfStale flips nf_status to SUSPENDED iff the profile has not
// heart-beat within missFactor granted intervals — the DB row is the
// arbiter, so a scheduler fire racing a just-landed heartbeat is a
// no-op (TS 29.510 §5.2.2.3.2: the NRF suspends an NF that "has not
// updated its profile for a configurable amount of time (longer than
// the heart-beat interval)"). defaultSeconds covers rows whose
// heart_beat_timer is NULL. Returns whether the row was flipped.
// Idempotent: an already-SUSPENDED profile is never re-flipped.
func (s *Postgres) SuspendIfStale(ctx context.Context, id uuid.UUID, missFactor, defaultSeconds int) (bool, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return false, ErrNotStarted
	}
	const q = `
UPDATE nf_profile
SET nf_status = 'SUSPENDED'
WHERE nf_instance_id = $1
  AND nf_status IN ('REGISTERED', 'UNDISCOVERABLE')
  AND last_heartbeat_at <= NOW() - make_interval(secs => COALESCE(heart_beat_timer, $3) * $2)`
	tag, err := pool.Exec(ctx, q, id, missFactor, defaultSeconds)
	if err != nil {
		return false, fmt.Errorf("store: suspend-if-stale %s: %w", id, err)
	}
	return tag.RowsAffected() == 1, nil
}

// HeartbeatMeta is the supervision-relevant slice of one profile row.
type HeartbeatMeta struct {
	Status          string
	IntervalSeconds *int
	LastHeartbeatAt time.Time
}

// HeartbeatMeta returns the supervision columns for one NF instance,
// or ErrNotFound.
func (s *Postgres) HeartbeatMeta(ctx context.Context, id uuid.UUID) (*HeartbeatMeta, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	var m HeartbeatMeta
	err := pool.QueryRow(ctx,
		`SELECT nf_status, heart_beat_timer, last_heartbeat_at FROM nf_profile WHERE nf_instance_id = $1`,
		id).Scan(&m.Status, &m.IntervalSeconds, &m.LastHeartbeatAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: heartbeat meta %s: %w", id, err)
	}
	return &m, nil
}

// PatchField applies a JSON-Patch-replace on one of the whitelisted
// scalar fields. Anything off-whitelist returns ErrUnsupportedPatch.
// The full JSON-Patch spec (move, copy, test, add-into-array, ...) is
// Phase-2; the heartbeat hot path only needs replace on /nfStatus,
// /load, /capacity.
func (s *Postgres) PatchField(ctx context.Context, id uuid.UUID, path string, value any) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	col, ok := patchPathToColumn[path]
	if !ok {
		return ErrUnsupportedPatch
	}
	q := fmt.Sprintf(`UPDATE nf_profile SET %s = $1, last_heartbeat_at = NOW() WHERE nf_instance_id = $2`, col)
	tag, err := pool.Exec(ctx, q, value, id)
	if err != nil {
		return fmt.Errorf("store: patch %s %s: %w", id, path, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ErrUnsupportedPatch is returned for a JSON-Patch path the NRF
// declines to apply (anything outside patchPathToColumn).
var ErrUnsupportedPatch = errors.New("store: patch path not supported")

// patchPathToColumn whitelists the JSON-Patch /paths the NRF will
// honour and maps each to the underlying SQL column. The values must
// be JSON-compatible scalars (PG handles the conversion via $N
// parameter binding).
var patchPathToColumn = map[string]string{
	"/nfStatus": "nf_status",
	"/load":     "load",
	"/capacity": "capacity",
}

// List returns NFProfiles matching the optional nfType filter.
// limit defaults to 100 if zero / negative.
func (s *Postgres) List(ctx context.Context, nfType string, limit int) ([]*gen.NFProfile, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	if limit <= 0 {
		limit = 100
	}
	q := `
SELECT nf_instance_id,
       nf_type, nf_status, heart_beat_timer,
       plmn_list, s_nssais, nsi_list,
       fqdn, ipv4_addresses, ipv6_addresses,
       capacity, load, priority,
       nf_services, custom_info
FROM nf_profile
WHERE nf_status = 'REGISTERED'`
	args := []any{}
	if nfType != "" {
		q += ` AND nf_type = $1`
		args = append(args, nfType)
		q += ` ORDER BY registered_at LIMIT $2`
		args = append(args, limit)
	} else {
		q += ` ORDER BY registered_at LIMIT $1`
		args = append(args, limit)
	}
	rows, err := pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list: %w", err)
	}
	defer rows.Close()
	out := make([]*gen.NFProfile, 0)
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(
			&id, new(string), new(string), new(*int),
			new([]byte), new([]byte), new([]byte),
			new(*string), new([]byte), new([]byte),
			new(*int), new(*int), new(*int),
			new([]byte), new([]byte),
		); err != nil {
			return nil, fmt.Errorf("store: list scan: %w", err)
		}
		// Cheaper to re-query the row through Get so the JSON
		// unmarshal lives in one place.
		p, err := s.Get(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("store: list refetch: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list iter: %w", err)
	}
	return out, nil
}

// scanProfile builds a gen.NFProfile from one pgx.Row.
func scanProfile(id uuid.UUID, row pgx.Row) (*gen.NFProfile, error) {
	var (
		nfType, nfStatus    string
		heartBeat           *int
		plmnRaw, snssaiRaw  []byte
		nsiRaw              []byte
		fqdn                *string
		ipv4Raw, ipv6Raw    []byte
		capacity, loadV, pr *int
		servicesRaw         []byte
		customRaw           []byte
	)
	if err := row.Scan(
		&nfType, &nfStatus, &heartBeat,
		&plmnRaw, &snssaiRaw, &nsiRaw,
		&fqdn, &ipv4Raw, &ipv6Raw,
		&capacity, &loadV, &pr,
		&servicesRaw, &customRaw,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: scan %s: %w", id, err)
	}
	p := &gen.NFProfile{
		NfInstanceId:   id, // openapi_types.UUID == uuid.UUID
		NfType:         gen.NFType(nfType),
		NfStatus:       gen.NFStatus(nfStatus),
		HeartBeatTimer: heartBeat,
		Fqdn:           fqdn,
		Capacity:       capacity,
		Load:           loadV,
		Priority:       pr,
	}
	unmarshalIfPresent(plmnRaw, &p.PlmnList)
	unmarshalIfPresent(snssaiRaw, &p.SNssais)
	unmarshalIfPresent(nsiRaw, &p.NsiList)
	unmarshalIfPresent(ipv4Raw, &p.Ipv4Addresses)
	unmarshalIfPresent(ipv6Raw, &p.Ipv6Addresses)
	unmarshalIfPresent(servicesRaw, &p.NfServices)
	unmarshalIfPresent(customRaw, &p.CustomInfo)
	return p, nil
}

func unmarshalIfPresent(raw []byte, dst any) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	_ = json.Unmarshal(raw, dst)
}
