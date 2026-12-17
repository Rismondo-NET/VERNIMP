-- 0080 shipped Windows tray suggestions off. Turn them on only where the
-- default was never changed through the console or API and no administrator
-- scoped suggestions by host or group. Even an empty group preserves the
-- old default. Suggestions do not grant delivery rights.
-- Bump the revision only on a change and only when accounts already exist.
UPDATE access_policy
SET windows_destinations_disabled=0, revision=revision+EXISTS(SELECT 1 FROM users)
WHERE singleton=1 AND windows_destinations_disabled=1
  AND NOT EXISTS (
    SELECT 1 FROM audit_log
    WHERE action='access.configure' AND object_type='access_policy' AND object_id='windowsDestinations'
  )
  AND NOT EXISTS (
    SELECT 1 FROM worker_hosts
    WHERE request_destination_choice<>'inherit' OR destination_group_id IS NOT NULL
  )
  AND NOT EXISTS (SELECT 1 FROM windows_destination_groups);
