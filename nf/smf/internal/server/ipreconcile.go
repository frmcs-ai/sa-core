// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// UE-IP lease reconciliation — renew what we still own, reclaim what
// nobody does.
//
// The UE-IP ledger (smf_ue_ip) had no way back: a session released
// explicitly returned its address, and a session lost any other way —
// SMF killed, UPF gone, run aborted — left its row forever. The 10k-cp
// rung made that concrete: 3998 rows survived one killed run.
//
// Under the free-list allocator (migration 000003) that leak is no
// longer merely untidy. The index is DELETED from smf_ip_free when it
// is claimed, so an orphaned ledger row removes that address from the
// pool permanently, and a long-lived deployment bleeds capacity with
// every ungraceful loss.
//
// The reclaim rule has to be safe before it is useful, because handing
// a live UE's address to a second UE is far worse than holding a dead
// one. So expiry is not a timer on the session: this sweep renews the
// leases of every session THIS SMF still holds — read from its own N4
// session index, the authoritative owner list — and only then reaps
// what is left. A row whose lease has expired is therefore one that no
// SMF renewed, which is exactly the definition of an orphan.
package server

import (
	"context"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/ipam"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"log/slog"
)

// LeaseReconcileEvery is how often the sweep runs. Frequent relative to
// the lease TTL (hours), so a session needs to miss many consecutive
// sweeps — not one blip — before it could ever be considered orphaned.
var LeaseReconcileEvery = config.OperatorDuration("SMF_IPAM_RECONCILE_INTERVAL")

// leaseRenewer is the subset of ipam.Allocator this sweep needs, so the
// handler can be tested without a database.
type leaseRenewer interface {
	RenewLeases(ctx context.Context, keys []ipam.SessionKey) (int64, error)
	ReapExpired(ctx context.Context) (int64, error)
}

// ReconcileIPLeases renews the leases of the sessions this SMF owns and
// reclaims expired allocations into the free list. Returns
// (renewed, reaped).
//
// Best-effort and idempotent: safe to run on every replica
// concurrently. Renewal is a single batched statement; reclamation is a
// single atomic DELETE-then-INSERT, so an address can never be in both
// tables or neither.
func (h *Handlers) ReconcileIPLeases(ctx context.Context) (int64, int64) {
	al, ok := h.leaseAllocator()
	if !ok {
		return 0, 0 // allocator has no lease surface (test double)
	}

	// RENEW FIRST, ALWAYS. Reaping before renewing would race the sweep
	// against its own evidence and could reclaim a live session.
	keys := h.ownedSessions(ctx)
	var renewed int64
	if len(keys) > 0 {
		n, err := al.RenewLeases(ctx, keys)
		if err != nil {
			// Do NOT reap after a failed renewal: without fresh leases
			// the expiry set is meaningless and we could reclaim live
			// addresses. Skip this round entirely.
			slog.Error("smf: ip lease renewal failed — skipping reclaim this round",
				"err", err, "sessions", len(keys))
			return 0, 0
		}
		renewed = n
	}

	reaped, err := al.ReapExpired(ctx)
	if err != nil {
		slog.Error("smf: ip lease reclaim failed", "err", err)
		return renewed, 0
	}
	if reaped > 0 {
		// Worth an INFO: a non-zero reap means addresses were orphaned,
		// i.e. sessions died without releasing. Steady-state should be 0.
		slog.Info("smf: reclaimed orphaned UE IPs into the free list",
			"reclaimed", reaped, "renewed", renewed, "owned", len(keys))
	}
	return renewed, reaped
}

// ownedSessions reads the per-UPF N4 session index and resolves each
// ref to the (dnn, supi, pduSessionId) that keys its IP allocation.
//
// A ref that no longer resolves is simply skipped — the session is gone
// and its address SHOULD fall out of lease.
func (h *Handlers) ownedSessions(ctx context.Context) []ipam.SessionKey {
	// indexRefs: the index is SHARDED (see indexShardKey). Reading the
	// bare key would see only the pre-sharding legacy record, and a
	// lease sweep that believes this SMF owns no sessions releases
	// addresses that are still in use.
	refs, err := h.indexRefs(ctx, h.indexKey())
	if err != nil && len(refs) == 0 {
		slog.Warn("smf: lease sweep could not read the N4 session index",
			"err", err, "index", h.indexKey())
		return nil
	}
	keys := make([]ipam.SessionKey, 0, len(refs))
	for _, ref := range refs {
		smCtx, err := h.load(ctx, ref)
		if err != nil {
			continue // gone, or unreadable: let the lease lapse
		}
		keys = append(keys, ipam.SessionKey{
			DNN: smCtx.DNN, SUPI: smCtx.SUPI, PSI: smCtx.PDUSessionID,
		})
	}
	return keys
}

// leaseAllocator exposes the lease surface of the configured allocator.
func (h *Handlers) leaseAllocator() (leaseRenewer, bool) {
	al, ok := h.ipam.(leaseRenewer)
	return al, ok
}
