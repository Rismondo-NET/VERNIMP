package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"

func init() {
	register(vernimpconsole.New)
}
