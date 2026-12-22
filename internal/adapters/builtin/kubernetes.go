package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/kubernetes"

func init() { register(kubernetes.New) }
