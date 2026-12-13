package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/azurekeyvault"

func init() {
	register(azurekeyvault.New)
}
