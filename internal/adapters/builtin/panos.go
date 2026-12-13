package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/panos"

func init() { register(panos.New) }
