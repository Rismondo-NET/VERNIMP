package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/netscaler"

func init() {
	register(netscaler.New)
}
