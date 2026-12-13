package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/redfish"

func init() {
	register(redfish.New)
}
