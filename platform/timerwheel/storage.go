// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timerwheel

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// Shard-scoped durable storage.
//
// # WHY THE FLAT LAYOUT DID NOT SCALE
//
// Every durable timer used to live in one storage, and Recover listed
// all of it and threw away what this instance did not own. So a takeover
// of ONE shard read EVERY timer in the NF — at 500M, tens of millions of
// records transferred and decoded to keep the 1/64 that mattered, and it
// happened on every pod start and every membership change, which is
// exactly when the core is already degraded.
//
// Writing each shard to its own storage makes recovery proportional to
// what an instance actually owns. Nothing else changes: the record
// contents, the pacing, the ownership rule and the fire path are
// identical.
//
// # THE SHARD COUNT IS NOW PART OF THE DURABLE LAYOUT
//
// Which is the one real hazard this introduces, so it is handled rather
// than documented away. If Shards changes, records sit in storages the
// new mapping never looks at — and worse, a record recovered under the
// new mapping would be re-persisted to a different storage and the old
// copy left behind to be recovered again forever.
//
// So the layout records its own shard count. On a mismatch the wheel
// MIGRATES: it reads every old storage and moves every record to where
// the NEW mapping puts it, regardless of who owns it — relocation is a
// property of the data, not of whoever happens to be running. Arming
// stays ownership-gated. That separation is what makes the marker
// honest: the first instance to finish has moved EVERYTHING, so a peer
// reading "migration done" is reading the truth.
//
// It costs one estate-wide scan, once, which is the honest price of a
// reshard.
//
// The same path handles the upgrade from the flat layout: no marker
// means "one legacy storage", and the first recovery drains it.

// layoutStorage holds the marker, in a storage of its own so it can
// never be mistaken for a timer by a listing.
func (w *Wheel) layoutStorage() string { return w.cfg.Storage + "-layout" }

const layoutRecordID = "layout"

// storageFor is the durable storage of one shard.
func (w *Wheel) storageFor(shard int) string {
	return fmt.Sprintf("%s-%03d", w.cfg.Storage, shard)
}

// storageForEntity is storageFor via the entity's shard.
func (w *Wheel) storageForEntity(entityKey string) string {
	return w.storageFor(w.shardIndexFor(entityKey))
}

type layout struct {
	Shards int `json:"shards"`
}

// readLayout returns the shard count the durable records were written
// under, and whether a marker existed at all.
//
// A read FAILURE is reported as "no marker", which routes into the
// migration path: re-reading the legacy storage costs a scan, while
// assuming the current layout when it might be wrong strands timers.
// The expensive answer is the safe one here.
func (w *Wheel) readLayout(ctx context.Context) (int, bool) {
	blob, err := w.cfg.Store.GetRecord(ctx, w.cfg.Realm, w.layoutStorage(), layoutRecordID)
	if err != nil || len(blob) == 0 {
		return 0, false
	}
	var l layout
	if json.Unmarshal(blob, &l) != nil || l.Shards <= 0 {
		return 0, false
	}
	return l.Shards, true
}

func (w *Wheel) writeLayout(ctx context.Context) {
	blob, err := json.Marshal(layout{Shards: len(w.shards)})
	if err != nil {
		return
	}
	if err := w.cfg.Store.PutRecord(ctx, w.cfg.Realm, w.layoutStorage(),
		layoutRecordID, blob); err != nil {
		// Not fatal: the cost of a missing marker is that the next
		// recovery takes the migration path, which is correct, just
		// slower. Losing timers would be the alternative.
		w.log.Warn("timerwheel: could not record the storage layout", "err", err)
	}
}

// recoverFrom loads one storage, arming what this instance owns.
//
// adopt=true is the migration mode: a record whose entity now belongs
// in a DIFFERENT storage is rewritten there and removed from the source,
// so the next recovery finds it in one place only. Without that, a
// reshard would leave a copy behind to be re-armed on every future
// start — a timer that fires forever.
func (w *Wheel) recoverFrom(ctx context.Context, storage string, adopt bool) (armed, paced int, err error) {
	recs, err := w.cfg.Store.ListRecords(ctx, w.cfg.Realm, storage)
	if err != nil {
		return 0, 0, fmt.Errorf("timerwheel: recover list %s: %w", storage, err)
	}
	now := time.Now()
	for id, blob := range recs {
		var dt durableTimer
		if json.Unmarshal(blob, &dt) != nil || dt.EntityKey == "" || dt.ID == "" {
			continue // a malformed record must not stop the recovery
		}
		// MOVE regardless of ownership, ARM only what is owned.
		//
		// The two are deliberately separate. An earlier version moved
		// only owned records, and the fleet case broke it: the first
		// instance to finish writes the layout marker, so every other
		// instance then reads "migration done" and takes the normal
		// path — leaving every record belonging to a shard the first
		// instance did not own stranded in the old storage forever.
		//
		// Relocation is a property of the DATA, not of who happens to
		// be running it, so whoever gets there first moves everything
		// and the marker is then honest. Concurrent migrators are safe:
		// the put is idempotent and a delete of an already-moved record
		// is tolerated.
		if adopt {
			if dst := w.storageForEntity(dt.EntityKey); dst != storage {
				if perr := w.cfg.Store.PutRecord(ctx, w.cfg.Realm, dst, id, blob); perr != nil {
					// Leave the original alone: a half-migrated record
					// that is still readable somewhere beats one that
					// is readable nowhere.
					w.log.Warn("timerwheel: migrate timer", "from", storage,
						"to", dst, "record", id, "err", perr)
					continue
				}
				if derr := w.cfg.Store.DeleteRecord(ctx, w.cfg.Realm, storage, id); derr != nil {
					w.log.Warn("timerwheel: remove migrated timer",
						"storage", storage, "record", id, "err", derr)
				}
			}
		}
		if !w.cfg.Owner.Owns(w.shardIndexFor(dt.EntityKey)) {
			continue
		}
		// PACE the past-due ones. Everything already expired fires the
		// moment it is armed, so a shard taken over after a pod loss
		// would dump its whole backlog into the dispatch queue at once
		// — a self-inflicted storm aimed at a core that is already one
		// instance down. Future deadlines are untouched: they carry
		// their own spacing.
		deadline := dt.Deadline
		if w.cfg.RecoverRate > 0 && !deadline.After(now) {
			deadline = w.pacePastDue()
			paced++
		}
		// upsertUnlessInFlight, not upsert: this record may be one the
		// clock has already popped and handed to dispatch, whose
		// durable delete has not landed yet. Re-arming it there fires
		// the same expiry twice.
		if !w.shardFor(dt.EntityKey).upsertUnlessInFlight(&entry{
			entityKey: dt.EntityKey,
			id:        dt.ID,
			deadline:  deadline,
			ev:        fsm.Event{Type: dt.EventType},
			// Recovered AT the current epoch: a record read from the
			// store is one this instance is entitled to now, whatever
			// epoch armed it originally.
			epoch: w.epoch(),
		}) {
			continue
		}
		armed++
	}
	return armed, paced, nil
}
