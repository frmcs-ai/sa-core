// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package ipam allocates UE IPv4 addresses from a per-deployment
// pool, backed by Postgres so allocations survive SMF pod death and
// are race-safe across replicas (TS 23.501 §5.8.2.2: the SMF handles
// UE IP address management for PDU session types IPv4/IPv6).
//
// The allocator is deliberately Postgres, not UDSF: an allocation is
// a uniqueness claim, and the one component in the stack that hands
// out uniqueness under concurrency is the durable DB — the same
// reasoning that put the NRF's profiles there.
package ipam

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// seedTimeout bounds the one-off pool seed. A /12 is ~1M rows per
// (dnn, upf); Postgres does that in seconds, but the ceiling is set for
// the worst realistic pool rather than the typical one, because the
// failure mode of it being too SHORT is a livelock that never seeds.
var seedTimeout = config.OperatorDuration("SMF_IPAM_SEED_TIMEOUT")

// ErrPoolExhausted is returned by Allocate when every index in the
// pool is taken.
var ErrPoolExhausted = errors.New("ipam: pool exhausted")

// Observer brackets one Allocate call for saturation accounting: it
// returns the function to call when the allocation completes. It is
// package-level, not per-Allocator, on purpose — the SMF builds one
// Allocator per UPF anchor in fleet mode, and the question "is IPAM
// the binding resource" is asked of the SMF, not of one anchor.
//
// Allocate is a plausible serialiser: every call runs a lowest-free
// anti-join over generate_series(2, capacity), and every replica races
// for the SAME lowest index, so under concurrent load inserters convoy
// on the unique-index row lock and retry. That cost is paid in
// Postgres wait time — invisible to CPU gauges — which is exactly what
// this hook makes visible. Nil (default) costs one atomic load.
var observer atomic.Pointer[func() func()]

// SetObserver installs the bracket. Pass nil to remove it.
func SetObserver(f func() func()) {
	if f == nil {
		observer.Store(nil)
		return
	}
	observer.Store(&f)
}

// Allocator hands out addresses base+index for index in [1, capacity].
type Allocator struct {
	// poolFn resolves the pgx pool lazily: the DB pool is opened in
	// the lifecycle Start phase, after the Allocator is constructed,
	// so we can't capture a *pgxpool.Pool at New time.
	poolFn   func() *pgxpool.Pool
	base     netip.Addr
	capacity int

	// allocBits is the prefix length handed to ONE UE.
	//
	// For IPv4 it is 32: the UE gets a single address, and index i means
	// base+i. For IPv6 it is 64 by default, because TS 23.501 §5.8.2.2.2
	// allocates a PREFIX per PDU session rather than an address — the UE
	// forms its own interface identifier inside it. So index i means the
	// i'th /64 in the pool, and the address returned is that prefix's
	// base.
	allocBits int

	// leaseTTL is how long an allocation stays valid without renewal.
	// It is a CRASH SAFETY NET, not a session lifetime: a live session
	// has its lease refreshed from the SMF's own N4 session index, and a
	// released session returns its index immediately. Long by design —
	// reclaiming an address that is still in use hands two UEs the same
	// IP, which is far worse than holding a dead one for a day.
	leaseTTL time.Duration

	// seeded remembers which (dnn, upf) index spaces this process has
	// already confirmed present in smf_ip_free, so the steady-state
	// Allocate is ONE statement with no preamble. The DB marker
	// (smf_ip_pool) is the durable truth; this is just a cache.
	seeded sync.Map // key: dnn + NUL + upf
}

// New builds an Allocator over the given pool CIDR (e.g.
// "10.45.0.0/16"). poolFn resolves the pgx pool at call time (nil
// until the DB component's Start has run). Network and broadcast
// addresses are excluded by starting indices at 1 and capping
// capacity at hosts-2.
// MaxPoolIndices caps how many entries a single (dnn, upf) free list is
// seeded with.
//
// It exists because IPv6 pools are not enumerable. An IPv4 /16 holds
// 65,534 usable addresses and materialising that as rows is fine; an
// IPv6 /32 holds 2^32 /64 prefixes and a /48 holds 65,536, so "seed the
// whole pool" stops being a sentence that means anything. The free list
// is the right mechanism — it is what removed the allocation convoy —
// but it has to be seeded with a WINDOW of the pool rather than the
// pool. Raise this to raise the concurrent-session ceiling; it costs
// one row per index.
//
// 1,048,576 covers the 1M rung with the pool arithmetic unchanged.
const MaxPoolIndices = 1 << 20

// DefaultV6AllocBits is the per-UE prefix length for IPv6 pools.
// TS 23.501 §5.8.2.2.2: the UE is given a prefix and forms its own
// interface identifier, and /64 is what SLAAC requires.
const DefaultV6AllocBits = 64

// New builds an Allocator over the given pool CIDR. IPv4 pools hand out
// single addresses ("10.45.0.0/16"); IPv6 pools hand out a /64 per PDU
// session ("2001:db8:a000::/48" ⇒ 65,536 sessions).
func New(poolFn func() *pgxpool.Pool, cidr string) (*Allocator, error) {
	return NewWithAllocBits(poolFn, cidr, 0)
}

// NewWithAllocBits is New with an explicit per-UE prefix length. 0
// picks the default for the family (32 for IPv4, 64 for IPv6).
func NewWithAllocBits(poolFn func() *pgxpool.Pool, cidr string, allocBits int) (*Allocator, error) {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("ipam: parse pool CIDR %q: %w", cidr, err)
	}
	pfx = pfx.Masked()
	addrBits := pfx.Addr().BitLen() // 32 or 128

	if allocBits == 0 {
		if pfx.Addr().Is4() {
			allocBits = 32
		} else {
			allocBits = DefaultV6AllocBits
		}
	}
	if allocBits < pfx.Bits() || allocBits > addrBits {
		return nil, fmt.Errorf(
			"ipam: per-UE prefix /%d is not inside pool %s", allocBits, cidr)
	}

	// How many allocation units the pool holds, saturating: 2^96 does
	// not fit in an int and must not silently wrap to something small.
	span := allocBits - pfx.Bits()
	capacity := MaxPoolIndices
	if span < 62 {
		if n := int64(1) << uint(span); n < int64(capacity) {
			capacity = int(n)
		}
	}

	if pfx.Addr().Is4() {
		// IPv4 keeps the historical reservations: index 0 is the network
		// address and the last is broadcast, so usable indices are
		// [1, hosts-2] and capacity counts hosts-2. Unchanged, so an
		// existing deployment's free list still matches.
		if pfx.Bits() > 30 {
			return nil, fmt.Errorf("ipam: pool %q too small (need at least /30)", cidr)
		}
		if capacity >= 2 {
			capacity -= 2
		}
	}
	// IPv6 has NO broadcast address and the all-zeros prefix is a
	// perfectly good /64, so nothing is reserved. Seeding still starts
	// at index 2 (see ensurePool) purely so one statement serves both
	// families; losing two prefixes out of 65,536 is not worth a second
	// code path.

	return &Allocator{
		poolFn:    poolFn,
		base:      pfx.Addr(),
		capacity:  capacity,
		allocBits: allocBits,
		leaseTTL:  DefaultLeaseTTL,
	}, nil
}

// PrefixLen is the per-UE prefix length. Callers building the PCO / RA
// need it: an IPv6 UE is told a prefix, not an address.
func (a *Allocator) PrefixLen() int { return a.allocBits }

// Capacity is how many concurrent sessions this pool can carry — the
// free-list window, not the pool's mathematical size. Bounded by
// MaxPoolIndices.
func (a *Allocator) Capacity() int { return a.capacity }

// pool resolves the live pgx pool, or an error if the DB isn't up.
func (a *Allocator) pool() (*pgxpool.Pool, error) {
	if p := a.poolFn(); p != nil {
		return p, nil
	}
	return nil, errors.New("ipam: db pool not started")
}

// addr computes the address for an allocation index.
//
// IPv4: base + index, 32-bit.
//
// IPv6: base + (index << (128 - allocBits)), i.e. the index'th prefix
// of length allocBits — 128-BIT arithmetic, done over the 16-byte array
// because Go has no uint128. The shift is the part worth stating: for a
// /64 allocation, index 1 is base + 2^64, not base + 1. Adding the
// index to the low word instead would hand every session an address
// inside the SAME /64 and every UE would believe it owned the whole
// prefix.
func (a *Allocator) addr(index int) netip.Addr {
	if a.base.Is4() {
		b := a.base.As4()
		v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		v += uint32(index)
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	b := a.base.As16()
	hi := binary.BigEndian.Uint64(b[0:8])
	lo := binary.BigEndian.Uint64(b[8:16])

	// delta = index << (128 - allocBits), as a 128-bit value split into
	// (dHi, dLo). Go defines a shift >= the operand width as 0, so the
	// shift==0 and shift==64 edges need no special casing.
	shift := uint(128 - a.allocBits)
	n := uint64(index)
	var dHi, dLo uint64
	if shift >= 64 {
		dHi, dLo = n<<(shift-64), 0
	} else {
		dHi, dLo = n>>(64-shift), n<<shift
	}

	sumLo := lo + dLo
	var carry uint64
	if sumLo < lo {
		carry = 1
	}
	binary.BigEndian.PutUint64(b[0:8], hi+dHi+carry)
	binary.BigEndian.PutUint64(b[8:16], sumLo)
	return netip.AddrFrom16(b)
}

// Allocate claims an address for (dnn, supi, pduSessionId) from THIS
// allocator's pool, recorded under the given upf key (""=legacy
// single-anchor). Idempotent for the same UPF: a retried
// CreateSMContext gets its existing address back. A claim held under
// a DIFFERENT upf means the session is being re-anchored (UPF
// failover re-selection) — the old claim is released and a fresh
// address is allocated from this UPF's carve-out, because each UPF
// only routes/NATs its own pool.
//
// Allocate is used with one Allocator per UPF (fleet mode) or one
// deployment-wide Allocator with upf="" (legacy) — the (dnn, upf,
// ip_index) primary key keeps every pool's index space independent.
func (a *Allocator) Allocate(ctx context.Context, dnn, upf, supi string, pduSessionID int) (netip.Addr, error) {
	if obs := observer.Load(); obs != nil {
		defer (*obs)()()
	}
	pool, err := a.pool()
	if err != nil {
		return netip.Addr{}, err
	}
	// Existing claim? (dnn,supi,psi) is globally unique across UPFs.
	var idx int
	var ownerUpf string
	err = pool.QueryRow(ctx,
		`SELECT ip_index, upf FROM smf_ue_ip WHERE dnn=$1 AND supi=$2 AND pdu_session_id=$3`,
		dnn, supi, pduSessionID).Scan(&idx, &ownerUpf)
	if err == nil {
		if ownerUpf == upf {
			return a.addr(idx), nil
		}
		// Re-anchor: drop the other UPF's claim and RETURN ITS INDEX TO
		// THAT UPF's FREE LIST, then fall through to a fresh allocation
		// from this UPF's pool. Releasing without returning the index
		// would leak an address out of the pool on every failover.
		if _, derr := pool.Exec(ctx, releaseSQL,
			dnn, supi, pduSessionID); derr != nil {
			return netip.Addr{}, fmt.Errorf("ipam: re-anchor release: %w", derr)
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return netip.Addr{}, fmt.Errorf("ipam: lookup: %w", err)
	}

	// Claim a free index from the FREE LIST — one row, no scan.
	//
	// Index 1 (base+1) is reserved for the UPF's DN-side gateway (the
	// UE's default gateway on the DNN subnet), so UE addresses start at
	// index 2; the seeder honours that.
	//
	// WHY A FREE LIST. Both earlier shapes derived "free" by SCANNING:
	// an anti-join over generate_series against the ledger, first from
	// the lowest index (which also made every replica collide on the
	// same row), then from a random start in a bounded window. The
	// random start removed the collisions but not the cost — the 10k-cp
	// rung measured all five SMF replicas at ipam-latency ~992% of a
	// 50 ms SLO at just 50 calls/s, CPU idle. The SCAN was the expense,
	// not the contention.
	//
	// Taking one row from a free list is O(1), and SKIP LOCKED is the
	// exact primitive for "give me any free one, never queue behind
	// another transaction": concurrent allocators take DIFFERENT rows
	// instead of contending for the same one. There is no retry loop
	// here any more, because there is nothing left to race for.
	//
	// The DELETE and the INSERT are ONE statement, hence atomic: an
	// index can never end up absent from both tables (leaked) or
	// present in both (double-allocated), whatever happens mid-flight.
	if err := a.ensurePool(ctx, pool, dnn, upf); err != nil {
		return netip.Addr{}, err
	}
	err = pool.QueryRow(ctx, claimSQL, dnn, supi, pduSessionID, upf, a.leaseTTL.Seconds()).Scan(&idx)
	if err == nil {
		return a.addr(idx), nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		// No row came back: either the pool really is exhausted, or this
		// session already holds an address. Distinguish them, so an
		// idempotent retry is never reported as "pool exhausted".
		var eidx int
		var eowner string
		if serr := pool.QueryRow(ctx,
			`SELECT ip_index, upf FROM smf_ue_ip WHERE dnn=$1 AND supi=$2 AND pdu_session_id=$3`,
			dnn, supi, pduSessionID).Scan(&eidx, &eowner); serr == nil && eowner == upf {
			return a.addr(eidx), nil
		}
		return netip.Addr{}, ErrPoolExhausted
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		// The only uniqueness left to fire is (dnn, supi,
		// pdu_session_id): a CONCURRENT DUPLICATE of this same session
		// (a retried CreateSMContext fanned to two replicas). The
		// (dnn, upf, ip_index) PK cannot collide any more, because
		// SKIP LOCKED hands every claimant a distinct row. And since
		// the claim is a single statement, the failed INSERT rolled
		// back its own DELETE — the free row is still on the list.
		var eidx int
		var eowner string
		if serr := pool.QueryRow(ctx,
			`SELECT ip_index, upf FROM smf_ue_ip WHERE dnn=$1 AND supi=$2 AND pdu_session_id=$3`,
			dnn, supi, pduSessionID).Scan(&eidx, &eowner); serr == nil {
			if eowner == upf {
				return a.addr(eidx), nil // idempotent: same anchor won the race
			}
			// Anchored onto a DIFFERENT UPF concurrently. This allocator
			// cannot return that address (different base), so name the
			// conflict rather than report something misleading.
			return netip.Addr{}, fmt.Errorf(
				"ipam: session %s/%d anchored on %q, not %q (concurrent re-anchor)",
				supi, pduSessionID, eowner, upf)
		}
	}
	return netip.Addr{}, fmt.Errorf("ipam: allocate: %w", err)
}

// claimSQL takes ONE free index and moves it into the ledger, in a
// single atomic statement.
//
// SKIP LOCKED is what removes the convoy: a claimant whose candidate
// row is locked by another transaction moves to the next row instead
// of waiting for it. ORDER BY ip_index keeps addresses tidy and makes
// the lookup a one-row index descent; it does not reintroduce
// contention, because SKIP LOCKED means "tidy if free, else the next".
const claimSQL = `
WITH claimed AS (
    DELETE FROM smf_ip_free
     WHERE ctid = (SELECT ctid FROM smf_ip_free
                    WHERE dnn = $1 AND upf = $4
                    ORDER BY ip_index
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED)
 RETURNING ip_index
)
INSERT INTO smf_ue_ip (dnn, upf, ip_index, supi, pdu_session_id, lease_expires_at)
SELECT $1, $4, ip_index, $2, $3, now() + make_interval(secs => $5::double precision)
  FROM claimed
RETURNING ip_index`

// releaseSQL drops a session's claim and RETURNS the index to the free
// list of whichever UPF held it — one statement, so an address can
// never be lost between the two tables. ON CONFLICT DO NOTHING keeps a
// double release harmless.
const releaseSQL = `
WITH freed AS (
    DELETE FROM smf_ue_ip
     WHERE dnn = $1 AND supi = $2 AND pdu_session_id = $3
 RETURNING dnn, upf, ip_index
)
INSERT INTO smf_ip_free (dnn, upf, ip_index)
SELECT dnn, upf, ip_index FROM freed
ON CONFLICT DO NOTHING`

// Warm seeds a (dnn, upf) index space BEFORE any UE needs it.
//
// ensurePool is otherwise reachable only from Allocate, which means the
// first PDU session for an anchor pays for seeding the whole pool on
// its critical path. At a /12 that is ~1M rows: measured leg timing put
// IPAM at 112ms mean with a tail past EIGHT SECONDS, and the AMF's ~5s
// client deadline turns that tail into failed establishments for UEs
// whose only mistake was arriving first.
//
// Seeding is idempotent and cheap to repeat (the marker short-circuits
// it), so callers should invoke this whenever an anchor becomes known
// -- at startup, and again when the NRF adds one to the fleet.
//
// Errors are worth logging but not fatal: Allocate still seeds lazily,
// so a failed warm costs latency on the first session rather than
// correctness.
func (a *Allocator) Warm(ctx context.Context, dnn, upf string) error {
	pool, err := a.pool()
	if err != nil {
		return err
	}
	return a.ensurePool(ctx, pool, dnn, upf)
}

// ensurePool seeds this (dnn, upf) index space into the free list once.
//
// Seeding is idempotent and serialised by a transaction-scoped advisory
// lock, so the SMF replicas racing to serve the first PDU session of a
// fresh deployment produce exactly one seed: the winner fills the list
// and records the marker, the losers block on the lock and then see the
// marker. The in-process cache keeps steady-state Allocate down to the
// single claim statement.
func (a *Allocator) ensurePool(ctx context.Context, pool *pgxpool.Pool, dnn, upf string) error {
	key := dnn + "\x00" + upf
	if _, ok := a.seeded.Load(key); ok {
		return nil
	}

	// THE SEED MUST NOT INHERIT THE REQUEST DEADLINE.
	//
	// Seeding materialises every address as a row --
	// generate_series(2, capacity) -- so its cost scales with the pool.
	// At a /17 (32,766 rows) that finished well inside one request. At a
	// /12 (1,048,574 rows) it does not, and the caller here is
	// CreateSMContext carrying the AMF's ~5s client deadline.
	//
	// The result was a LIVELOCK, observed live at 1M: the INSERT was
	// cancelled at ~5s and rolled back, the next request took the
	// advisory lock and started the same 1M-row insert from scratch, and
	// the pool could never commit. Postgres showed 2 advisory locks
	// granted and 217 waiting; the SMF sat at 9996% of its ipam-latency
	// SLO with every PDU establishment failing and NOTHING logged.
	//
	// A pool that takes longer to seed than one request allows can never
	// be seeded from the request path, so the seed gets its own context:
	// detached from the caller's cancellation, with a deadline sized for
	// the work rather than for the UE waiting on it. The caller still
	// fails fast -- it just no longer destroys the work in progress.
	seedCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), seedTimeout)
	defer cancel()
	ctx = seedCtx

	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("ipam: seed begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once Commit has run

	// TWO KEYS, NOT ONE CONCATENATED STRING. The obvious version joined
	// dnn and upf with a NUL separator and hashed that — but Postgres
	// TEXT cannot contain a NUL byte, so every call died with
	//     invalid byte sequence for encoding "UTF8": 0x00
	// which made ensurePool fail, seeding never run, and every Allocate
	// past the few reclaimed rows return 500. Found live at 600 calls/s:
	// smf_ip_pool was empty and 247 of 270 CreateSMContext calls failed.
	// The two-int form of pg_advisory_xact_lock takes the parts
	// separately, so nothing has to be joined at all.
	if _, err := tx.Exec(ctx,
		`SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`,
		dnn, upf); err != nil {
		return fmt.Errorf("ipam: seed lock: %w", err)
	}
	// READ THE STORED CAPACITY, NOT MERELY WHETHER A MARKER EXISTS.
	// The marker is keyed on (dnn, upf) alone, so once a pool had been
	// seeded the CIDR became permanently inert: widening SMF_UE_CIDR
	// changed a.capacity and the ConfigMap, and this function saw
	// "present" and returned. A 1M rung ran with the ConfigMap reading
	// 10.0.0.0/11 (2,097,150 addresses) while the seeded pool was still
	// the old /16 -- 65,532 across two UPFs. Registration reached
	// 845,077 because it needs no address; the PDU phase then allocated
	// 65,530, hit zero free, and stalled with the config apparently
	// correct everywhere an operator would look.
	var storedCap int64
	present := true
	switch err := tx.QueryRow(ctx,
		`SELECT capacity FROM smf_ip_pool WHERE dnn=$1 AND upf=$2`,
		dnn, upf).Scan(&storedCap); {
	case errors.Is(err, pgx.ErrNoRows):
		present = false
	case err != nil:
		return fmt.Errorf("ipam: seed check: %w", err)
	}

	// GROW ONLY. Extending appends indices nothing can yet hold, so it
	// is safe under live traffic. SHRINKING is not: addresses above the
	// new capacity may be in use, and reclaiming them would hand a
	// second session an address already routed to another UE. A shrink
	// is therefore refused rather than half-applied -- draining the
	// pool is an operator decision, not a side effect of a config edit.
	if present && storedCap < int64(a.capacity) {
		if _, err := tx.Exec(ctx,
			`INSERT INTO smf_ip_free (dnn, upf, ip_index)
			 SELECT $1, $2, i FROM generate_series($3::int + 1, $4::int) AS i
			 ON CONFLICT DO NOTHING`, dnn, upf, storedCap, a.capacity); err != nil {
			return fmt.Errorf("ipam: pool extend fill: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`UPDATE smf_ip_pool SET capacity=$3 WHERE dnn=$1 AND upf=$2`,
			dnn, upf, a.capacity); err != nil {
			return fmt.Errorf("ipam: pool extend marker: %w", err)
		}
	}
	if !present {
		// Fill the list, then subtract whatever the ledger already
		// holds — so seeding an EXISTING deployment (upgrading from the
		// scan allocator) never hands out an address that is in use.
		if _, err := tx.Exec(ctx,
			`INSERT INTO smf_ip_free (dnn, upf, ip_index)
			 SELECT $1, $2, i FROM generate_series(2, $3::int) AS i
			 ON CONFLICT DO NOTHING`, dnn, upf, a.capacity); err != nil {
			return fmt.Errorf("ipam: seed fill: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`DELETE FROM smf_ip_free f USING smf_ue_ip u
			  WHERE f.dnn = u.dnn AND f.upf = u.upf AND f.ip_index = u.ip_index
			    AND f.dnn = $1 AND f.upf = $2`, dnn, upf); err != nil {
			return fmt.Errorf("ipam: seed subtract held: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO smf_ip_pool (dnn, upf, capacity) VALUES ($1, $2, $3)
			 ON CONFLICT (dnn, upf) DO NOTHING`, dnn, upf, a.capacity); err != nil {
			return fmt.Errorf("ipam: seed marker: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("ipam: seed commit: %w", err)
	}
	a.seeded.Store(key, struct{}{})
	return nil
}

// Release frees the address held by (dnn, supi, pduSessionId) — for
// ANY upf owner: release is keyed by the session identity, not the
// anchor, so tearing down a re-anchored session never leaks the row.
// Idempotent: releasing an unheld tuple is a no-op.
func (a *Allocator) Release(ctx context.Context, dnn, supi string, pduSessionID int) error {
	pool, err := a.pool()
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx, releaseSQL, dnn, supi, pduSessionID)
	if err != nil {
		return fmt.Errorf("ipam: release: %w", err)
	}
	return nil
}

// DefaultLeaseTTL is the crash-safety window for an allocation that is
// never renewed. Deliberately long: reclaiming an address still in use
// would hand two UEs the same IP.
var DefaultLeaseTTL = config.OperatorDuration("SMF_IPAM_LEASE_TTL")

// SetLeaseTTL overrides the lease window (0 keeps the default).
func (a *Allocator) SetLeaseTTL(d time.Duration) {
	if d > 0 {
		a.leaseTTL = d
	}
}

// SessionKey identifies one allocation for renewal.
type SessionKey struct {
	DNN  string
	SUPI string
	PSI  int
}

// RenewLeases pushes the lease of every listed session out by the TTL.
//
// The caller is the SMF walking its OWN N4 session index — the
// authoritative list of sessions it still holds — so a row whose lease
// then expires is one that no SMF claims any more. That is what makes
// reclamation safe: expiry means "nobody renewed this", not "the timer
// ran out on a live call".
//
// One statement for the whole batch (unnest), so a 10k-session SMF
// renews in a single round trip rather than 10k.
func (a *Allocator) RenewLeases(ctx context.Context, keys []SessionKey) (int64, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	pool, err := a.pool()
	if err != nil {
		return 0, err
	}
	dnns := make([]string, len(keys))
	supis := make([]string, len(keys))
	psis := make([]int32, len(keys))
	for i, k := range keys {
		dnns[i], supis[i], psis[i] = k.DNN, k.SUPI, int32(k.PSI)
	}
	tag, err := pool.Exec(ctx, `
UPDATE smf_ue_ip u
   SET lease_expires_at = now() + make_interval(secs => $4::double precision)
  FROM unnest($1::text[], $2::text[], $3::int[]) AS k(dnn, supi, psi)
 WHERE u.dnn = k.dnn AND u.supi = k.supi AND u.pdu_session_id = k.psi`,
		dnns, supis, psis, a.leaseTTL.Seconds())
	if err != nil {
		return 0, fmt.Errorf("ipam: renew leases: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ReapExpired returns every expired allocation to its UPF's free list.
//
// One statement, so the ledger row and the free-list row can never both
// exist (double allocation) nor both be missing (permanent pool loss) —
// the same atomicity the claim relies on. Safe to run concurrently on
// every replica: whichever transaction gets the row does the work, the
// others simply see fewer rows.
//
// This is the fix for the leak the 10k-cp rung exposed: 3998 ledger
// rows survived a killed run with nothing to reclaim them, and under
// the free list such a row removes its address from the pool forever.
func (a *Allocator) ReapExpired(ctx context.Context) (int64, error) {
	pool, err := a.pool()
	if err != nil {
		return 0, err
	}
	tag, err := pool.Exec(ctx, `
WITH expired AS (
    DELETE FROM smf_ue_ip
     WHERE lease_expires_at IS NOT NULL AND lease_expires_at < now()
 RETURNING dnn, upf, ip_index
)
INSERT INTO smf_ip_free (dnn, upf, ip_index)
SELECT dnn, upf, ip_index FROM expired
ON CONFLICT DO NOTHING`)
	if err != nil {
		return 0, fmt.Errorf("ipam: reap expired: %w", err)
	}
	return tag.RowsAffected(), nil
}
