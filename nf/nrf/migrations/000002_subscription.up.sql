-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
--
-- NRF subscription table — TS 29.510 §6.1.6.2.16 SubscriptionData.
-- A consumer subscribes to NF-status notifications (register /
-- deregister / profile-change), optionally scoped to a requested NF
-- type. The row lives here (not in memory) so any NRF replica can
-- deliver notifications and serve the RemoveSubscription for a
-- subscription a peer created.

CREATE TABLE IF NOT EXISTS nf_subscription (
    -- NRF-assigned subscription identifier.
    subscription_id     UUID         PRIMARY KEY,

    -- TS 29.510 §6.1.6.2.16 nfStatusNotificationUri — callback URI.
    notification_uri    TEXT         NOT NULL,

    -- Optional subscription scope: notify only for this NF type.
    req_nf_type         TEXT         NULL,

    -- TS 29.510 §6.1.6.2.16 validityTime — NULL = no expiry.
    validity_time       TIMESTAMPTZ  NULL,

    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS nf_subscription_req_nf_type ON nf_subscription (req_nf_type);
