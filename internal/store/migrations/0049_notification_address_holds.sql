ALTER TABLE notification_channels ADD COLUMN private_addresses_held_since_ms INTEGER;
ALTER TABLE notification_channels ADD COLUMN private_addresses_unusable INTEGER NOT NULL DEFAULT 0 CHECK (private_addresses_unusable IN (0,1));

ALTER TABLE notification_outbox ADD COLUMN released_from_address_hold INTEGER NOT NULL DEFAULT 0 CHECK (released_from_address_hold IN (0,1));
CREATE INDEX notification_outbox_address_hold_queue ON notification_outbox(channel_id)
    WHERE released_from_address_hold=1 AND next_ms IS NOT NULL;
