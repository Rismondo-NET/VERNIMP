package cause

// Alert conditions about the record of deleted certificate keys that sits
// next to the database (internal/erasure). The alert's own message carries the
// specifics, such as the backup time or why the log could not be emptied, and
// the console shows it as a fact under these sentences.
const (
	ErasureLedgerInvalid       = "erasure_ledger_invalid"
	ErasureWALUnconfirmed      = "erasure_wal_unconfirmed"
	ErasuresAfterBackupUnknown = "erasures_after_backup_unknown"
)

func init() {
	registerFixedSentences(map[string]string{
		ErasureLedgerInvalid:       "VERNIMP paused permanent deletion and backups because it could not verify the record of deleted certificate keys.",
		ErasureWALUnconfirmed:      "VERNIMP deleted the certificate key but could not confirm that the database cleared its temporary log.",
		ErasuresAfterBackupUnknown: "Keys deleted since the backup may be available again because the restore had no newer record of deleted keys.",
	})
}
