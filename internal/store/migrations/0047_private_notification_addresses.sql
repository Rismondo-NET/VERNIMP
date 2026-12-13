ALTER TABLE notification_channels ADD COLUMN private_addresses_pending INTEGER NOT NULL DEFAULT 0 CHECK (private_addresses_pending IN (0,1));
UPDATE notification_channels SET private_addresses_pending=1 WHERE deleted=0;

ALTER TABLE heartbeat_settings ADD COLUMN private_addresses TEXT NOT NULL DEFAULT '[]';
ALTER TABLE heartbeat_settings ADD COLUMN private_addresses_pending INTEGER NOT NULL DEFAULT 0 CHECK (private_addresses_pending IN (0,1));
UPDATE heartbeat_settings SET private_addresses_pending=1 WHERE url_secret_id IS NOT NULL;
