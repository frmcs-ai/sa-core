-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- UDR SMF-selection subscription-data table.
--
-- Holds the provisioned SMF Selection Subscription Data
-- (TS 29.503 §6.1.6.2.6 / TS 29.505 §5.2.2.4) the UDM's SDM service
-- serves to the SMF (via the AMF) at PDU Session Establishment — the
-- per-S-NSSAI DNN configurations, including the slice default DNN.
-- Provisioned reference data (operator/BSS-owned), stored as one JSONB
-- document keyed by SUPI.
CREATE TABLE IF NOT EXISTS smf_sel_subscription (
    supi TEXT PRIMARY KEY,
    data JSONB NOT NULL
);
