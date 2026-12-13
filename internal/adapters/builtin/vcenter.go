package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/vcenter"

func init() {
	register(vcenter.New)
}
