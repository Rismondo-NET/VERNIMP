package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"

// WorkerAdapterType identifies the asynchronous adapter used by the worker channel.
const WorkerAdapterType = hostagent.Type

func init() {
	register(hostagent.New)
}
