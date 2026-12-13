package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/opnsense"

func init() {
	register(opnsense.New)
}
