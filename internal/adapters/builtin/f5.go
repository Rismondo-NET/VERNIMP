package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/f5"

func init() {
	register(f5.New)
}
