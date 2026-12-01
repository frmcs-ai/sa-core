-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- UDR auth-subscription table.
--
-- Schema is the persistent half of TS 29.505 §6.1.6.2.7
-- AuthenticationSubscription (Phase-1 fields). The live SQN counter
-- (atomic INCRBY) is kept in Valkey by the UDM; the floor is
-- write-behind-flushed here via PATCH /authentication-subscription.
--
-- The encrypted columns (enc_permanent_key, enc_opc_key, enc_topc_key)
-- carry ciphertext that the UDM decrypts in-process — the UDR never
-- sees plaintext key material on the wire.

CREATE TABLE IF NOT EXISTS auth_subscription (
    -- supi per TS 23.003 §2.2A. "imsi-001010000000001" form.
    supi                                TEXT        PRIMARY KEY,

    -- 5G_AKA | EAP_AKA_PRIME | EAP_TLS  (TS 29.505 §6.1.6.3.5)
    authentication_method               TEXT        NOT NULL
        CHECK (authentication_method IN ('5G_AKA', 'EAP_AKA_PRIME', 'EAP_TLS')),

    -- K, encrypted at rest. TS 35.205 §5.
    enc_permanent_key                   TEXT        NULL,

    protection_parameter_id             TEXT        NULL,

    -- SequenceNumber subobject (TS 29.505 §6.1.6.2.7) — flattened.
    -- sqn_scheme: GENERAL | NON_TIME_BASED | TIME_BASED (TS 33.102 §C.1)
    sqn_scheme                          TEXT        NULL
        CHECK (sqn_scheme IS NULL OR sqn_scheme IN ('GENERAL','NON_TIME_BASED','TIME_BASED')),
    sqn                                 TEXT        NULL,      -- 48-bit hex per TS 33.102 §C.1
    sqn_ind_length                      INTEGER     NULL CHECK (sqn_ind_length IS NULL OR (sqn_ind_length >= 0 AND sqn_ind_length <= 32)),
    sqn_last_indexes                    JSONB       NULL,      -- map[string]int

    -- AMF (16 bits hex), TS 33.102 §6.3.2.
    authentication_management_field     TEXT        NULL,

    -- Milenage cipher selector / OP family selector, TS 35.205 / TS 35.206.
    algorithm_id                        TEXT        NULL,

    -- OPc + topc, encrypted at rest. TS 35.205 §8.3.
    enc_opc_key                         TEXT        NULL,
    enc_topc_key                        TEXT        NULL,

    -- If true, the AV is generated remotely (legacy HSS); UDM should
    -- not mint locally. Phase 1 deployments default false.
    vector_generation_in_hss            BOOLEAN     NULL,

    created_at                          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Updated-at touch on every modification.
CREATE OR REPLACE FUNCTION auth_subscription_touch_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER auth_subscription_touch
BEFORE UPDATE ON auth_subscription
FOR EACH ROW
EXECUTE FUNCTION auth_subscription_touch_updated_at();
