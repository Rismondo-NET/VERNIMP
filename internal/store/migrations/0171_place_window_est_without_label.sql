-- The maintenance window of one place. Empty: the place follows the window of
-- its system. Otherwise the stored window, or {"days":"off"} for any time. All
-- places of one certificate on one system have the same value: they are
-- delivered in one change.
ALTER TABLE bindings ADD COLUMN delivery_window TEXT NOT NULL DEFAULT '';

-- The one EST profile of a tenant that also answers at the address without a
-- label (RFC 7030 3.2.2). Off for all profiles, and never for two.
ALTER TABLE scep_profiles ADD COLUMN without_label INTEGER NOT NULL DEFAULT 0 CHECK(without_label IN (0,1));
CREATE UNIQUE INDEX scep_profiles_without_label ON scep_profiles(without_label) WHERE without_label=1;
