-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- UDR AMF (3GPP access) registration context table.
--
-- Holds the serving-AMF registration context (TS 29.503 §6.2.6.2.2 /
-- TS 29.505 §5.2.10) the UDM's UECM service reads/writes. Unlike the
-- provisioned subscription-data tables this is UE *context* data
-- (read-write, created at registration and deleted at deregistration),
-- but the storage shape is the same: one opaque JSONB doc per SUPI.
-- Keeping it in the UDR (not pod-local) is what lets any UDM replica
-- answer "which AMF serves this UE?" and drive dereg-notification.
CREATE TABLE IF NOT EXISTS amf_context (
    supi TEXT PRIMARY KEY,
    data JSONB NOT NULL
);
