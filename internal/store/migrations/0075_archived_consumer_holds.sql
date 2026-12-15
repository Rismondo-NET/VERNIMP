-- Removing an inventory entry does not remove a certificate on the target.
-- Keep peer cleanups conservative even if the last active binding is gone.
-- An ID here is historical, not a reference to a live credential or profile.
CREATE TABLE archived_consumer_holds (
    connection_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    PRIMARY KEY (connection_id, fingerprint)
);

CREATE TRIGGER keep_archived_consumer_evidence AFTER UPDATE OF removed_name ON consumers
WHEN OLD.removed_name IS NULL AND NEW.removed_name IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO archived_consumer_holds (connection_id, fingerprint)
    SELECT OLD.connection_profile_id, v.fingerprint
      FROM deployments d JOIN versions v ON v.id=d.version_id
      WHERE d.consumer_id=NEW.id AND d.state='succeeded'
    UNION
    SELECT OLD.connection_profile_id, p.configured_fp
      FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id
      WHERE d.consumer_id=NEW.id AND d.state='succeeded' AND p.configured_fp<>''
    UNION
    SELECT OLD.connection_profile_id, p.replaces_fp
      FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id
      WHERE d.consumer_id=NEW.id AND d.state='succeeded' AND p.replaces_fp<>'';
END;
