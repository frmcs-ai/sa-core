-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- TS 29.519 clauses 5.2.4 and 5.4.2.4: subscriber UE Policy Set.
-- The standards-defined JSON object is retained verbatim so the PCF, not the
-- UDR, interprets UE policy section identifiers and binary section contents.
CREATE TABLE IF NOT EXISTS ue_policy_set (
    supi TEXT PRIMARY KEY,
    data JSONB NOT NULL
);
