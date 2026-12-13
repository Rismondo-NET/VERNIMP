package adapters

import "context"

// ImportOrigin is historical evidence only. A matching read-back does not
// establish who created an object, or whether anyone else now depends on it.
type ImportOrigin string

const (
	CreatedObject ImportOrigin = "created"
	AgentManaged  ImportOrigin = "agent_managed"
)

// ImportRecorder distinguishes an acknowledged creation or a managed agent
// import from reuse of a pre-existing object. Empty means unknown.
type ImportRecorder interface {
	ImportWithOrigin(context.Context, Target, Request, string) (ImportOrigin, error)
}
