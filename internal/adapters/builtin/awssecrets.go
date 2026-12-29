package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/awssecrets"

func init() {
	register(awssecrets.New)
}
