-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- Allocated addresses get a LEASE, so an orphan can be reclaimed.
--
-- Until now nothing ever reclaimed a row from smf_ue_ip that lost its
-- session: no TTL, no lease, no sweeper. The 10k-cp rung left 3998 rows
-- (1999 per UPF) behind from a single run killed mid-flight, and they
-- would have stayed forever.
--
-- Under the SCAN allocator that only made the scan slower. Under the
-- FREE LIST (000003) it is worse: the index was deleted from
-- smf_ip_free when it was claimed, so an orphaned ledger row removes
-- that address from the pool PERMANENTLY. A long-running deployment
-- would bleed capacity with every ungraceful SMF or UPF loss.
--
-- The lease is renewed from the AUTHORITATIVE owner list — the SMF
-- walks its own N4 session index (UDSF) and refreshes the leases of
-- sessions it still holds. A row whose lease has expired is therefore
-- one that no SMF claims any more, and reclaiming it is safe.
--
-- Default is deliberately long: reclamation is a safety net for
-- crashes, not a session lifetime. A session is normally released
-- explicitly, which returns its index immediately.
ALTER TABLE smf_ue_ip
    ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ;

-- Existing rows predate leases. Give them one so the reaper can reason
-- about them at all, rather than treating NULL as "never expires" and
-- leaking exactly the rows this migration exists to reclaim.
UPDATE smf_ue_ip
   SET lease_expires_at = now() + INTERVAL '24 hours'
 WHERE lease_expires_at IS NULL;

-- The reaper's only query is "expired rows", so index the predicate.
CREATE INDEX IF NOT EXISTS smf_ue_ip_lease
    ON smf_ue_ip (lease_expires_at);
