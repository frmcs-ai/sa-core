-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- Dropping the free list is safe: smf_ue_ip remains the authority on
-- which indices are held, so the pre-free-list scan allocator can be
-- restored without data loss (it derives "free" by anti-join).
DROP TABLE IF EXISTS smf_ip_free;
DROP TABLE IF EXISTS smf_ip_pool;
