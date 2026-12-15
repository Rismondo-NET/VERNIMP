-- Console grants are separate from installation settings. Keep the original
-- environment even after removal, including for reviewed agent addresses.
CREATE TABLE device_addresses (
    address TEXT PRIMARY KEY,
    environment TEXT NOT NULL CHECK(environment IN ('production','lab','staging')),
    state TEXT NOT NULL CHECK(state IN ('allowed','removed','restore','defaults'))
);
CREATE TABLE device_address_policy (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    defaults_digest TEXT NOT NULL DEFAULT '',
    revision TEXT NOT NULL,
    last_change TEXT NOT NULL DEFAULT ''
);
INSERT INTO device_address_policy(singleton, revision) VALUES(1, lower(hex(randomblob(16))));
