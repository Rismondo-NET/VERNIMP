package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"

func init() {
	register(entra.New)
}
