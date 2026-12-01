-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.

DROP TRIGGER IF EXISTS nf_profile_touch ON nf_profile;
DROP FUNCTION IF EXISTS nf_profile_touch_updated_at();
DROP INDEX IF EXISTS nf_profile_nf_type;
DROP TABLE IF EXISTS nf_profile;
