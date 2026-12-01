-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- UDR Session Management subscription-data table.
--
-- Holds the provisioned Session Management Subscription Data
-- (TS 29.503 §6.1.6.2.9 / TS 29.505 §5.2.5) — the per-S-NSSAI/per-DNN
-- PDU-session config (session types, SSC modes, session-AMBR) the SMF
-- reads at PDU Session Establishment. Stored as one opaque JSONB
-- document (the SessionManagementSubscriptionData array) per SUPI.
CREATE TABLE IF NOT EXISTS sm_subscription (
    supi TEXT PRIMARY KEY,
    data JSONB NOT NULL
);
