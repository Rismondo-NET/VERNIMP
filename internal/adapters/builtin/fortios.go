package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"

// FortiOSAdapterType identifies the adapter the devserver's FortiGate double uses.
const FortiOSAdapterType = fortios.Type

func init() {
	register(fortios.New)
}
