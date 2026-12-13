package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/truenas"

func init() {
	register(truenas.New)
	register(truenas.NewCore)
}
