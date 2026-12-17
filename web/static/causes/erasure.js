(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;

  register({
    erasure_ledger_invalid: plain('alert', 'the record of deleted keys needs repair', 'Restore the latest intact copy of the record for this installation. Follow “Certificate key erasure” in the runbook. VERNIMP checks again at startup and on permanent deletion.'),
    erasure_wal_unconfirmed: plain('key', 'a deleted key may remain on disk', 'VERNIMP tries again at the next permanent deletion or startup. If this warning stays open, check for other programs reading the database.'),
    erasures_after_backup_unknown: plain('undo', 'keys deleted after the backup may be back', 'Before acknowledging the restore, check your records for certificates deleted since the backup. Acknowledging closes this warning. Keep the affected keys out of use and delete those certificates again.', '#settings/backup', 'Review the restore'),
  });
})();
