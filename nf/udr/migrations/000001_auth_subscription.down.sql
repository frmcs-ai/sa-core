-- Copyright (c) 2026 MakeMyTechnology. All rights reserved.
DROP TRIGGER IF EXISTS auth_subscription_touch ON auth_subscription;
DROP FUNCTION IF EXISTS auth_subscription_touch_updated_at();
DROP TABLE IF EXISTS auth_subscription;
