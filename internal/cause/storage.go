package cause

const (
	DiskSpace         = "disk_space"
	TenantUnavailable = "tenant_unavailable"
	TenantFilesRemain = "tenant_files_remain"
)

func init() {
	registerFixedSentences(map[string]string{
		DiskSpace:         "The server is running out of disk space. When the disk is full, VERNIMP can no longer save changes, renew certificates or create backups.",
		TenantUnavailable: "One tenant is closed because its data could not be verified, opened or changed. The other tenants keep working.",
		TenantFilesRemain: "The files of a deleted tenant could not be removed. Its key is erased, so nobody can read them any more.",
	})
}
