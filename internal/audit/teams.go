package audit

import (
	"context"
	"maps"
)

type actingTeamKey struct{}

// WithActingTeam adds audit attribution after authorization has succeeded.
func WithActingTeam(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, actingTeamKey{}, id)
}

// WithoutActingTeam prevents tenant-local attribution crossing a boundary.
func WithoutActingTeam(ctx context.Context) context.Context {
	return context.WithValue(ctx, actingTeamKey{}, "")
}

func attributeTeam(ctx context.Context, event Event) Event {
	if team, ok := ctx.Value(actingTeamKey{}).(string); ok && team != "" {
		event.Detail = maps.Clone(event.Detail)
		if event.Detail == nil {
			event.Detail = make(map[string]any)
		}
		event.Detail["actingTeamId"] = team
	}
	return event
}
