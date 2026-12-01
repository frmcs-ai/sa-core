-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- IP allocation becomes a FREE LIST, not a scan.
--
-- Until now Allocate found an address by scanning for the lowest free
-- index: an anti-join over generate_series(2, capacity) with a
-- NOT EXISTS against the ledger, on every single call. Two costs, and
-- the 10k-cp rung measured both:
--
--   * the scan itself is O(pool) and grows as the pool fills;
--   * every replica scanned from the same end, so they all targeted
--     the SAME index — PK collision, retry, wait on each other's row
--     lock.
--
-- Randomising the start point removed the collisions but NOT the cost:
-- all five SMF replicas still sat at ipam-latency ~992% of a 50 ms SLO
-- (saturation ~10) at only 50 calls/s, while idling on CPU. The scan
-- was the expense, not the contention.
--
-- A free list makes a claim O(1): take one row, skip any row another
-- transaction has locked, never wait. This is the textbook shape for a
-- shared allocator, and SKIP LOCKED is precisely the primitive for
-- "give me any free one, don't queue behind anybody".
--
--   smf_ip_free  — one row per AVAILABLE index, per (dnn, upf) space.
--   smf_ip_pool  — marker: this (dnn, upf) space has been seeded, and
--                  with what capacity. Seeding is idempotent and
--                  serialised by an advisory lock in the allocator.
--
-- The ledger (smf_ue_ip) keeps its meaning and all its constraints:
-- it remains the authority on who holds what. smf_ip_free is the
-- complement — indices that are free — and the allocator moves rows
-- between them inside a SINGLE statement, so a crash can never leave
-- an index in both or in neither.

CREATE TABLE IF NOT EXISTS smf_ip_free (
    dnn      TEXT    NOT NULL,
    upf      TEXT    NOT NULL DEFAULT '',
    ip_index INTEGER NOT NULL CHECK (ip_index > 0),
    PRIMARY KEY (dnn, upf, ip_index)
);

-- The claim query orders by ip_index within a (dnn, upf) space, so the
-- PK's leading columns already serve it. Kept explicit for clarity of
-- intent: this index is what makes the claim O(1) rather than O(pool).
CREATE INDEX IF NOT EXISTS smf_ip_free_take
    ON smf_ip_free (dnn, upf, ip_index);

CREATE TABLE IF NOT EXISTS smf_ip_pool (
    dnn       TEXT        NOT NULL,
    upf       TEXT        NOT NULL DEFAULT '',
    capacity  INTEGER     NOT NULL,
    seeded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (dnn, upf)
);
