-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
ALTER TABLE smf_ue_ip DROP CONSTRAINT smf_ue_ip_pkey;
ALTER TABLE smf_ue_ip ADD PRIMARY KEY (dnn, ip_index);
ALTER TABLE smf_ue_ip DROP COLUMN IF EXISTS upf;
