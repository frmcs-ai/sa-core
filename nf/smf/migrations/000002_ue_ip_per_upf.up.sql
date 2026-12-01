-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- UPF fleet (Phase 2): the allocation lock becomes per-(dnn, upf) so
-- independent UPFs — each with its own DISJOINT UE-IP carve-out —
-- allocate from separate index spaces without colliding in the ledger.
-- upf='' is the legacy single-anchor world, so existing rows keep
-- their meaning unchanged.
--
-- The (dnn, supi, pdu_session_id) uniqueness stays GLOBAL: one PDU
-- session holds exactly one address regardless of which UPF anchors
-- it. Re-anchoring a session onto a different UPF (failover
-- re-selection) releases the old claim and allocates from the new
-- UPF's space — the allocator implements that swap.
ALTER TABLE smf_ue_ip ADD COLUMN IF NOT EXISTS upf TEXT NOT NULL DEFAULT '';
ALTER TABLE smf_ue_ip DROP CONSTRAINT smf_ue_ip_pkey;
ALTER TABLE smf_ue_ip ADD PRIMARY KEY (dnn, upf, ip_index);
