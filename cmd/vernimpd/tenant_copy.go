package main

import (
	"regexp"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
)

const tenantCopyMount = "/srv/vernimp-backup"
const repairMissing = "-all-missing-from"

var tenantCopyName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// A name selects an existing directory on the backup volume. Never take
// a database path, credential, launch record or digest from the command.
func parseTenantCopy(args []string) (key, name string, err error) {
	if len(args) != 3 || !tenantCopyName.MatchString(args[2]) {
		return "", "", errTenantChild
	}
	if args[1] != "-copy" && !(args[0] == "tenant-repair-stop" && args[1] == repairMissing) {
		return "", "", errTenantChild
	}
	switch args[0] {
	case "tenant-export-stop":
		return app.TenantExportKey, args[2], nil
	case "tenant-repair-stop":
		return app.TenantRepairKey, args[2], nil
	default:
		return "", "", errTenantChild
	}
}
