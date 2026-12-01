-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- Dropping the lease disables reclamation; allocations then live until
-- released explicitly, which is the pre-000004 behaviour (and leaks).
DROP INDEX IF EXISTS smf_ue_ip_lease;
ALTER TABLE smf_ue_ip DROP COLUMN IF EXISTS lease_expires_at;
