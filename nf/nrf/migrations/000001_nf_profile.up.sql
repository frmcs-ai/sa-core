-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- NRF nf_profile table — TS 29.510 §6.1.6.2.2 NFProfile, projected
-- into a relational schema. Fields are kept verbatim from the SBI
-- model where their type is scalar; PLMN list, S-NSSAI list, IP
-- addresses, and the nfServices array land in JSONB so the
-- application-level marshal/unmarshal stays one-to-one with the
-- generated gen.NFProfile struct.
--
-- Discovery queries filter mostly on (nf_type, nf_status) and a few
-- JSONB-membership predicates; the nf_type index covers the hot path.

CREATE TABLE IF NOT EXISTS nf_profile (
    -- TS 29.571 NfInstanceId — uuid in canonical 8-4-4-4-12 form.
    nf_instance_id      UUID         PRIMARY KEY,

    -- TS 29.510 §6.1.6.3.3 NFType enum.
    nf_type             TEXT         NOT NULL,

    -- TS 29.510 §6.1.6.3.4 NFStatus enum (REGISTERED|SUSPENDED|UNDISCOVERABLE).
    nf_status           TEXT         NOT NULL,

    -- TS 29.510 §6.1.6.2.2 heartBeatTimer (seconds). NULL = NF
    -- declined to negotiate (operator policy applies).
    heart_beat_timer    INTEGER      NULL CHECK (heart_beat_timer IS NULL OR heart_beat_timer > 0),

    -- Serving PLMNs (TS 29.571 PlmnId).
    plmn_list           JSONB        NULL,

    -- S-NSSAIs (TS 29.571 Snssai).
    s_nssais            JSONB        NULL,

    -- TS 29.510 §6.1.6.2.2 — nsiList, fqdn, IP addresses.
    nsi_list            JSONB        NULL,
    fqdn                TEXT         NULL,
    ipv4_addresses      JSONB        NULL,
    ipv6_addresses      JSONB        NULL,

    -- TS 29.510 §6.1.6.2.2 — operator-tunable selection knobs.
    capacity            INTEGER      NULL CHECK (capacity IS NULL OR (capacity >= 0 AND capacity <= 65535)),
    load                INTEGER      NULL CHECK (load IS NULL OR (load >= 0 AND load <= 100)),
    priority            INTEGER      NULL CHECK (priority IS NULL OR (priority >= 0 AND priority <= 65535)),

    -- TS 29.510 §6.1.6.2.3 — full NFService array.
    nf_services         JSONB        NULL,

    custom_info         JSONB        NULL,

    registered_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_heartbeat_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS nf_profile_nf_type ON nf_profile (nf_type)
    WHERE nf_status = 'REGISTERED';

-- Touch updated_at on every modification.
CREATE OR REPLACE FUNCTION nf_profile_touch_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER nf_profile_touch
BEFORE UPDATE ON nf_profile
FOR EACH ROW
EXECUTE FUNCTION nf_profile_touch_updated_at();
