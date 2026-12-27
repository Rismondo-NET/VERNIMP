package cause

const (
	Restored                 = "restored"
	NotContactedSinceRestore = "not_contacted_since_restore"
	BackupStale              = "backup_stale"
	BackupRetention          = "backup_retention"
)

func init() {
	registerFixedSentences(map[string]string{
		Restored:                 "This instance was restored from a backup, so automatic work is paused until an administrator reviews the targets and acknowledges the restore.",
		NotContactedSinceRestore: "This connection profile has not successfully contacted its device since restore.",
		BackupRetention:          "The cleanup of older backups stopped. Backups fill the storage until a later cleanup succeeds.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		BackupStale: func(c Cause, _ bool) string {
			ev := c.Evidence
			if detail := text(ev, "detail"); detail != "" {
				return detail
			}
			return "This instance needs a new verified backup."
		},
	})
}
