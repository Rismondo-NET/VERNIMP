package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/flytimp"

func init() {
	register(flytimp.New)
	register(flytimp.NewSTYRIMP)
}
