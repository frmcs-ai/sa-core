-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- UDR access-and-mobility subscription-data table.
--
-- Holds the provisioned Access and Mobility Subscription Data
-- (TS 29.503 §6.1.6.2.4 / TS 29.505 §5.2.2.3) the UDM's SDM service
-- serves to the AMF at registration — subscribed S-NSSAIs + UE-AMBR.
-- Stored as a JSONB document keyed by SUPI: it is provisioned
-- reference data (operator/BSS-owned), not live session state, so a
-- single opaque column is the right shape.
CREATE TABLE IF NOT EXISTS am_subscription (
    supi TEXT PRIMARY KEY,
    data JSONB NOT NULL
);
