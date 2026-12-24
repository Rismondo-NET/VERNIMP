package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/routeros"

func init() {
	register(routeros.New)
}
