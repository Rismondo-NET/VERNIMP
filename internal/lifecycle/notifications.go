package lifecycle

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
)

func (a Acting) SaveNotificationChannel(ctx context.Context, id string, in notify.ChannelInput) (notify.Channel, error) {
	if err := a.allow(authz.Manage); err != nil {
		return notify.Channel{}, err
	}
	return a.s.Notifications.SaveChannel(ctx, a.who.ID, id, in)
}

func (a Acting) DeleteNotificationChannel(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.Notifications.DeleteChannel(ctx, a.who.ID, id)
}

func (a Acting) SaveNotificationRule(ctx context.Context, id string, in notify.RuleInput) (notify.Rule, error) {
	if err := a.allow(authz.Manage); err != nil {
		return notify.Rule{}, err
	}
	return a.s.Notifications.SaveRule(ctx, a.who.ID, id, in)
}

func (a Acting) DeleteNotificationRule(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.Notifications.DeleteRule(ctx, a.who.ID, id)
}

// SendOverviewMail sends the regular summary once to one address.
func (a Acting) SendOverviewMail(ctx context.Context, channel, to string, r notify.Rule, o notify.Overview) (notify.Result, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return notify.Result{}, err
	}
	return a.s.Notifications.SendOverview(ctx, a.who.ID, channel, to, r, o)
}

func (a Acting) TestNotificationChannel(ctx context.Context, id string) (notify.Result, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return notify.Result{}, err
	}
	return a.s.Notifications.TestChannel(ctx, a.who.ID, id)
}
