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

type schedulerKey struct{}

// ByScheduler marks what the scheduler does with the rights of a person. The
// actor stays that person: "by the scheduler, for them".
func ByScheduler(ctx context.Context) context.Context {
	return context.WithValue(ctx, schedulerKey{}, true)
}

// Scheduled says that ctx comes from ByScheduler.
func Scheduled(ctx context.Context) bool { return ctx.Value(schedulerKey{}) != nil }

func attributeTeam(ctx context.Context, event Event) Event {
	team, _ := ctx.Value(actingTeamKey{}).(string)
	scheduled := Scheduled(ctx)
	if team == "" && !scheduled {
		return event
	}
	event.Detail = maps.Clone(event.Detail)
	if event.Detail == nil {
		event.Detail = make(map[string]any)
	}
	if team != "" {
		event.Detail["actingTeamId"] = team
	}
	if scheduled {
		event.Detail["byScheduler"] = true
	}
	return event
}
