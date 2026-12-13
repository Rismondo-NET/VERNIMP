package audit

import "context"

type mcpTokenKey struct{}

// WithMCPToken attaches the ID of an authenticated token for audit attribution.
// The ID is metadata and grants no authority.
func WithMCPToken(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, mcpTokenKey{}, id)
}

func MCPDetail(ctx context.Context, detail map[string]any) map[string]any {
	if id, ok := ctx.Value(mcpTokenKey{}).(string); ok {
		detail["via"], detail["token_id"] = "mcp", id
	}
	return detail
}
