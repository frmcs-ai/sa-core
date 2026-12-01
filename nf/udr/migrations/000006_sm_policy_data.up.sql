-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- UDR SM Policy Data table — TS 29.519 §5.4.2.5 SmPolicyData. Holds the
-- operator's per-(S-NSSAI, DNN) SM policy (charging method, aggregate
-- GBR caps) the PCF reads at SM Policy Association establishment. Stored
-- as one opaque JSONB document (the SmPolicyData object) per SUPI.
CREATE TABLE IF NOT EXISTS sm_policy_data (
    supi TEXT PRIMARY KEY,
    data JSONB NOT NULL
);
