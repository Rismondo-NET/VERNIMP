package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/packetfence"

func init() {
	register(packetfence.New)
}
