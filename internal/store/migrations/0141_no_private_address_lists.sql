-- The server of a notification channel or a heartbeat no longer needs its
-- private address in a list. What waited for that list may be sent.
-- Settings that are no JSON stay as they are, for the person who repairs them.
UPDATE notification_channels SET settings=CASE WHEN json_valid(settings) THEN json_remove(settings,'$.private_addresses') ELSE settings END,
    private_addresses_pending=0, private_addresses_unusable=0, private_addresses_held_since_ms=NULL;
UPDATE notification_outbox SET released_from_address_hold=0 WHERE released_from_address_hold=1;
UPDATE heartbeat_settings SET private_addresses='[]', private_addresses_pending=0;
-- This refusal also meant a missing entry of the list. The next ping says what is true now.
UPDATE heartbeat_settings SET result='', cause='', http_status=0, next_attempt_ms=0 WHERE cause='heartbeat_policy_refused';
UPDATE alerts SET state='closed', closed_ms=updated_ms
    WHERE state='open' AND object_type='system' AND object_id='destinations'
        AND condition IN ('destination_addresses_pending','notification_channel_unusable');
