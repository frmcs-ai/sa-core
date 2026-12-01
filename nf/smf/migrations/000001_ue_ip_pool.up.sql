-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- UE IPv4 allocation ledger. One row per allocated address; the
-- address itself is base(pool CIDR) + ip_index, computed in Go.
-- The (dnn, ip_index) primary key is the allocation lock: two SMF
-- replicas racing for the same index lose to a unique violation and
-- retry with the next free index — no advisory locks, no sequences
-- to leak on release.
CREATE TABLE IF NOT EXISTS smf_ue_ip (
    dnn            TEXT        NOT NULL,
    ip_index       INTEGER     NOT NULL CHECK (ip_index > 0),
    supi           TEXT        NOT NULL,
    pdu_session_id INTEGER     NOT NULL,
    allocated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (dnn, ip_index),
    UNIQUE (dnn, supi, pdu_session_id)
);
