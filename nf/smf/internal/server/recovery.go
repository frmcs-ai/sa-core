// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// N4 association recovery — re-creating the PFCP sessions the SMF
// owns after a UPF restart (TS 29.244 §8.2.65 Recovery Time Stamp:
// "the UTC time when the PFCP entity started" — a changed value on a
// later Heartbeat/Association Setup Response means the UP function
// restarted and its PFCP session state is gone).
//
// The UDSF's key-value surface has no list operation, so the SMF
// maintains a per-UPF session index record (storage=n4-session-index,
// recordID = the UPF's N4 endpoint) holding the SM-context refs
// anchored on that UPF — the same pattern as the PCF's SUPI →
// sm-policy binding index (nf/pcf/internal/server/updatenotify.go).
// The index is written best-effort at Create and pruned at delete; a
// missed entry degrades restoration for that one session only.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"net/netip"
	"strconv"

	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// UDSF storage bucket for the per-UPF session index.
const storageN4Index = "n4-session-index"

// storageN4SEID holds one tiny record PER SESSION mapping the CP F-SEID
// to the SM-context ref: the O(1) lookup the Downlink Data Report
// consumer needs.
//
// # WHY A SECOND MAPPING EXISTS
//
// The 1M SR/paging rung killed the paging leg at the first canary:
// every DLDR answered "unknown session" (cause 65) although the session,
// its index entry and its SM context were all present and readable.
// findByCPSEID resolved a SEID by scanning EVERY ref in the sharded
// per-UPF index — 257 UDSF records, ~40 MB, ~1M FNV hashes — per
// report, under a 10s budget, against a state tier still absorbing the
// release storm; and indexRefs tolerates partial reads SILENTLY, so a
// shard that timed out simply removed its sessions from the answer.
// The same scan had passed the 2K smoke an hour earlier: the defect is
// purely a population one.
//
// The index also measured 984,189 refs for 1,000,000 sessions — the
// detached best-effort index write loses ~1.6% under establishment
// load, which is an acceptable degradation for UPF-restart RECOVERY
// (its consumer) but kills paging outright for those UEs. Hence this
// record is written SYNCHRONOUSLY on the establishment path: it is one
// ~60-byte PUT with no read-modify-write contention, and paging
// correctness is allowed to cost establishment ~1ms where the 257-way
// index write was not.
const storageN4SEID = "n4-seid"

func seidRecordID(seid uint64) string { return strconv.FormatUint(seid, 10) }

type n4SEIDRecord struct {
	Ref string `json:"ref"`
}

// seidRecordPut writes the CP-SEID -> ref record. Synchronous by
// design; see storageN4SEID.
func (h *Handlers) seidRecordPut(ctx context.Context, seid uint64, ref string) error {
	raw, err := json.Marshal(n4SEIDRecord{Ref: ref})
	if err != nil {
		return err
	}
	return h.st.PutRecord(ctx, realm, storageN4SEID, seidRecordID(seid), state.Record{
		Body:        raw,
		ContentType: "application/json",
	})
}

// seidRecordGet resolves a CP-SEID to its SM-context ref. ok=false on
// not-found; transient read errors are logged and reported as a miss so
// the caller can fall back to the index scan.
func (h *Handlers) seidRecordGet(ctx context.Context, seid uint64) (string, bool) {
	rec, err := h.st.GetRecord(ctx, realm, storageN4SEID, seidRecordID(seid))
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("smf: read n4 seid record", "seid", seid, "err", err)
		}
		return "", false
	}
	var body n4SEIDRecord
	if err := json.Unmarshal(rec.Body, &body); err != nil || body.Ref == "" {
		h.logger.Warn("smf: decode n4 seid record", "seid", seid, "err", err)
		return "", false
	}
	return body.Ref, true
}

// seidRecordDelete drops the CP-SEID record (no-op when absent).
func (h *Handlers) seidRecordDelete(ctx context.Context, seid uint64) {
	if err := h.st.DeleteRecord(ctx, realm, storageN4SEID, seidRecordID(seid)); err != nil &&
		!errors.Is(err, state.ErrNotFound) {
		h.logger.Warn("smf: delete n4 seid record", "seid", seid, "err", err)
	}
}

// indexShards is how many records one UPF's session index is split
// across.
//
// # WHY THE INDEX IS SHARDED
//
// It used to be ONE record per UPF holding a map of every ref on that
// anchor, updated by read-modify-write on the establishment path:
//
//	GetRecord(key) -> unmarshal ALL refs -> add one -> PutRecord(ALL)
//
// So each establishment re-serialised the entire index, and every
// session on an anchor contended on a single key. That is O(n) per
// insert and O(n^2) over a population, and it does not show up at rung
// sizes where n is small.
//
// The 1M rung measured it. Per-leg establishment timing at 600/s:
//
//	index     1439.9 ms   <- 62% of the whole establishment
//	persist    407.1 ms
//	policy     267.7 ms
//	charging   163.5 ms
//	ipam        34.7 ms
//	n4           9.6 ms
//	total     2322.5 ms
//
// At ~500,000 refs per anchor the record is tens of megabytes, rewritten
// per session, by every SMF replica at once.
//
// 256 shards cuts both the record size and the contention by the same
// factor. The UDSF has no list operation -- which is why a single record
// existed at all -- so readers fan out over the shards instead, a cost
// paid only on recovery.
const indexShards = 256

// indexShardKey maps (upf, ref) to one shard record.
//
// FNV-1a, not maphash: the shard MUST be stable across processes and
// restarts, or a ref written by one replica is looked for in a
// different shard by the next and recovery silently loses sessions.
// Go's map hash is randomised per process, which is exactly wrong here.
func indexShardKey(key, ref string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(ref))
	return key + "#" + strconv.FormatUint(uint64(h.Sum32()%indexShards), 16)
}

// n4SessionIndex is the per-UPF index record body: the set of
// SM-context refs whose N4 session lives on this UPF.
type n4SessionIndex struct {
	Refs map[string]bool `json:"refs"`
}

// indexKey is the index record ID — the UPF's N4 endpoint from
// Config.N4Peer, with a stable fallback for configs predating the
// field (single-UPF deployments).
func (h *Handlers) indexKey() string {
	if h.cfg.N4Peer != "" {
		return h.cfg.N4Peer
	}
	return "default"
}

// indexAdd records ref in the anchor UPF's session index. Best-effort:
// failures are logged, not surfaced — the session itself is already
// durable; only its restart-restoration is degraded.
func (h *Handlers) indexAdd(ctx context.Context, ref string) {
	h.indexAddKey(ctx, h.indexKey(), ref)
}

// indexRemove drops ref from the anchor UPF's session index (no-op
// when absent).
func (h *Handlers) indexRemove(ctx context.Context, ref string) {
	h.indexRemoveKey(ctx, h.indexKey(), ref)
}

// indexAddKey records ref in the session index of the UPF identified
// by key (the anchor's N4 endpoint, or a local PSA's for ULCL legs).
func (h *Handlers) indexAddKey(ctx context.Context, key, ref string) {
	shard := indexShardKey(key, ref)
	idx := n4SessionIndex{Refs: map[string]bool{}}
	rec, err := h.st.GetRecord(ctx, realm, storageN4Index, shard)
	switch {
	case err == nil:
		if err := json.Unmarshal(rec.Body, &idx); err != nil || idx.Refs == nil {
			idx.Refs = map[string]bool{}
		}
	case !errors.Is(err, state.ErrNotFound):
		h.logger.Warn("smf: read n4 session index", "upf", key, "err", err)
		return
	}
	if idx.Refs[ref] {
		return
	}
	idx.Refs[ref] = true
	h.indexPersist(ctx, shard, idx)
}

// indexRemoveKey drops ref from the keyed session index (no-op when
// absent).
func (h *Handlers) indexRemoveKey(ctx context.Context, key, ref string) {
	shard := indexShardKey(key, ref)
	rec, err := h.st.GetRecord(ctx, realm, storageN4Index, shard)
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			h.logger.Warn("smf: read n4 session index", "upf", key, "err", err)
		}
		return
	}
	var idx n4SessionIndex
	if err := json.Unmarshal(rec.Body, &idx); err != nil || !idx.Refs[ref] {
		return
	}
	delete(idx.Refs, ref)
	h.indexPersist(ctx, key, idx)
}

// indexRefs lists the SM-context refs in the keyed session index.
func (h *Handlers) indexRefs(ctx context.Context, key string) ([]string, error) {
	seen := map[string]bool{}
	// The legacy UNSHARDED record, so an estate upgraded in place does
	// not lose the sessions written before sharding. Recovery reading
	// one record fewer than it should is a silent partial restore.
	ids := make([]string, 0, indexShards+1)
	ids = append(ids, key)
	for i := 0; i < indexShards; i++ {
		ids = append(ids, key+"#"+strconv.FormatUint(uint64(i), 16))
	}
	var firstErr error
	for _, id := range ids {
		rec, err := h.st.GetRecord(ctx, realm, storageN4Index, id)
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			// Keep going: a partial index is more useful for recovery
			// than none, and the caller still learns something failed.
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		var idx n4SessionIndex
		if err := json.Unmarshal(rec.Body, &idx); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for ref := range idx.Refs {
			seen[ref] = true
		}
	}
	if len(seen) == 0 && firstErr != nil {
		return nil, firstErr
	}
	if firstErr != nil {
		// PARTIAL reads must be LOUD. On the 1M rung a silent partial
		// answer here made every session in the unread shards "unknown"
		// to the DLDR path, and nothing anywhere said so.
		h.logger.Warn("smf: n4 session index read is PARTIAL — some shards failed; "+
			"sessions in them are invisible to this answer",
			"key", key, "refs", len(seen), "err", firstErr)
	}
	refs := make([]string, 0, len(seen))
	for ref := range seen {
		refs = append(refs, ref)
	}
	return refs, firstErr
}

func (h *Handlers) indexPersist(ctx context.Context, key string, idx n4SessionIndex) {
	raw, err := json.Marshal(idx)
	if err != nil {
		h.logger.Warn("smf: encode n4 session index", "upf", key, "err", err)
		return
	}
	if err := h.st.PutRecord(ctx, realm, storageN4Index, key, state.Record{
		Body:        raw,
		ContentType: "application/json",
	}); err != nil {
		h.logger.Warn("smf: persist n4 session index", "upf", key, "err", err)
	}
}

// deleteSMContext removes the SM-context record, its per-UPF index
// entry and its CP-SEID record in one place, so every release path
// keeps all three honest. The SEID is re-derived rather than loaded:
// establishment always sets CPSEID = cpSEID(ref).
func (h *Handlers) deleteSMContext(ctx context.Context, ref string) error {
	h.indexRemove(ctx, ref)
	h.seidRecordDelete(ctx, cpSEID(ref))
	return h.st.DeleteRecord(ctx, realm, storage, ref)
}

// RestoreN4Sessions re-creates on the UPF every PFCP session this SMF
// owns, from the UDSF-held SM contexts. Called by the PFCP heartbeat
// supervisor when a changed Recovery Time Stamp (TS 29.244 §8.2.65)
// reveals that the UPF restarted and lost its session state — the SMF
// is the authoritative owner (contexts in the UDSF) and can re-drive
// N4 from them:
//
//   - Session Establishment (§7.5.2) with the SAME CP F-SEID and a
//     CP-provided uplink F-TEID carrying the stored N3 TEID, so the
//     gNB's existing uplink tunnel keeps working without any N2
//     re-signalling.
//   - Session Modification (§7.5.4, Update FAR) re-activating the
//     downlink toward the persisted gNB tunnel for sessions that were
//     ACTIVATED.
//
// Best-effort per session: one failed re-creation is logged and the
// sweep continues; the aggregate error (non-nil when any session
// failed) tells the supervisor to keep the recovery pending so a
// later heartbeat fire retries.
func (h *Handlers) RestoreN4Sessions(ctx context.Context) error {
	// indexRefs, not a direct GetRecord: the index is SHARDED across
	// indexShards records per UPF (see indexShardKey). A reader that
	// fetches the bare key finds only the pre-sharding legacy record --
	// which on a sharded estate is empty, so recovery would restore
	// NOTHING and report success.
	refs, err := h.indexRefs(ctx, h.indexKey())
	if err != nil && len(refs) == 0 {
		return err
	}
	if len(refs) == 0 {
		return nil // no sessions on this UPF — nothing to restore
	}
	var failed int
	for _, ref := range refs {
		smCtx, err := h.load(ctx, ref)
		if errors.Is(err, state.ErrNotFound) {
			h.indexRemove(ctx, ref) // stale index entry
			continue
		}
		if err != nil {
			h.logger.Error("smf: restore: load sm context", "ref", ref, "err", err)
			failed++
			continue
		}
		// A session mid-release has no user plane left to restore.
		if smCtx.PendingProc == pendingRelease || smCtx.UpCnxState == "RELEASING" {
			continue
		}
		if err := h.restoreOne(ctx, smCtx); err != nil {
			h.logger.Error("smf: restore: re-create N4 session", "ref", ref, "err", err)
			failed++
			continue
		}
		h.logger.Info("smf: N4 session re-created after UPF restart",
			"ref", ref, "upSeid", smCtx.UPSEID, "n3Teid", smCtx.N3TEID)
	}
	if failed > 0 {
		return errors.New("smf: n4 restore incomplete")
	}
	return nil
}

// restoreOne re-establishes a single PFCP session from its persisted
// SM context and re-persists the (possibly new) UP-side identifiers.
func (h *Handlers) restoreOne(ctx context.Context, smCtx *SMContext) error {
	ueIP, err := netip.ParseAddr(smCtx.UEIPv4)
	if err != nil {
		return err
	}
	var n3Addr netip.Addr
	if smCtx.N3Addr != "" {
		n3Addr, _ = netip.ParseAddr(smCtx.N3Addr)
	}
	// Dedicated QoS flows ride the re-establishment: the UDSF-held
	// rule→flow map (smCtx.Flows) re-creates every per-flow PDR pair +
	// QER with the SAME QFIs and N4 IDs the UE's QoS rules reference —
	// no N1 re-signalling after a UPF restart.
	flows := make([]n4.QoSFlowParams, 0, len(smCtx.Flows))
	for _, f := range smCtx.Flows {
		flows = append(flows, n4FlowParams(f))
	}
	res, err := h.n4cFor(smCtx.UpfID).EstablishSession(ctx, n4.EstablishParams{
		CPSEID:       smCtx.CPSEID,
		SUPI:         smCtx.SUPI,
		PDUSessionID: smCtx.PDUSessionID,
		UEIP:         ueIP,
		DNN:          smCtx.DNN,
		DefaultQFI:   smCtx.DefaultQFI,
		AmbrULKbps:   kbpsFromBitRate(smCtx.AmbrUplink),
		AmbrDLKbps:   kbpsFromBitRate(smCtx.AmbrDownlink),
		// Preserve the N3 tunnel endpoint the gNB already targets.
		N3TEID: smCtx.N3TEID,
		N3Addr: n3Addr,
		Flows:  flows,
	})
	if err != nil {
		return err
	}
	// The restarted UPF allocated a fresh UP-SEID; the N3 F-TEID was
	// CP-provided so it is unchanged.
	smCtx.UPSEID = res.UPSEID
	smCtx.QERID = res.QERID

	// Re-activate the downlink for sessions that had a live gNB
	// tunnel (persisted at UpdateSmContext activation time).
	if smCtx.UpCnxState == "ACTIVATED" && smCtx.GnbTEID != 0 && smCtx.GnbAddr != "" {
		gnbAddr, err := netip.ParseAddr(smCtx.GnbAddr)
		if err != nil {
			return err
		}
		if err := h.n4cFor(smCtx.UpfID).ActivateDownlink(ctx, smCtx.UPSEID, gnbAddr, smCtx.GnbTEID); err != nil {
			return err
		}
	}
	// A session deactivated by AN Release (TS 23.502 §4.2.6) must come
	// back BUFF+NOCP — the fresh establishment installed the plain
	// establishment-time BUFF, which would silently drop the §7.5.8.2
	// Downlink Data Report (i.e. the paging trigger) after a UPF
	// restart.
	if smCtx.UpCnxState == upStateDeactivated {
		if err := h.n4cFor(smCtx.UpfID).DeactivateDownlink(ctx, smCtx.UPSEID); err != nil {
			return err
		}
	}
	// Re-create the anchor-side ULCL rules the restart wiped (ulcl.go):
	// the DL PDR with the CP-provided N9 F-TEID the surviving local
	// PSA still targets, and the breakout PDR/FAR toward the persisted
	// PSA2 N9 endpoint. The local PSA's own session is untouched — it
	// didn't restart.
	if len(smCtx.ULCLs) > 0 {
		if err := h.restoreULCLAnchor(ctx, smCtx); err != nil {
			return err
		}
	}
	return h.persist(ctx, smCtx)
}

// WaitIndexWrites blocks until every detached per-UPF index write
// started by this Handlers has finished.
//
// The index is written off the establishment path (it is best-effort,
// and at 1M it was 62% of establishment latency), which makes it
// eventually consistent. Two callers need "eventually" to have a bound:
//
//   - graceful shutdown, where an unflushed write silently costs that
//     session its restart-restoration -- the exact gap the index exists
//     to close;
//   - tests, which would otherwise race the goroutine and get "fixed"
//     with a sleep.
func (h *Handlers) WaitIndexWrites() { h.indexWrites.Wait() }
