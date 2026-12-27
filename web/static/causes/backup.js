(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;

  register({
    restored: plain('undo', 'this instance was restored from a backup', 'Review the restored inventory against the live systems, then acknowledge the restore.', '#settings/backup', 'Review the restore'),
    not_contacted_since_restore: plain('unreachable', 'the device has not answered since the restore', 'It is contacted again once the restore is acknowledged and its deliveries are resumed.', '#settings/backup', 'Open the restore review'),
    backup_stale: Object.assign(plain('expired', 'there is no recent verified backup', 'An administrator can choose Back up now in Backup. Copy the verified archive to another computer.', '#settings/backup', 'Open Backup'), { headline: 'detail' }),
    backup_retention: plain('alert', 'the cleanup of older backups stopped', 'The alert closes with the next successful cleanup of this folder.', '#settings/backup', 'Open Backup'),
  });
})();
