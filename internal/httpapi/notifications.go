package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The API exposes notification-specific validation text, not arbitrary storage
// or transport errors. Those could name an endpoint or contain private material.
func notificationAnswer(status int, v any, err error) (int, any, error) {
	if err == nil {
		return status, v, nil
	}
	switch {
	case errors.Is(err, notify.ErrInvalid):
		return failed(fmt.Errorf("%w: %s", lifecycle.ErrInvalid, err))
	case errors.Is(err, notify.ErrInUse):
		return failed(fmt.Errorf("%w: %w", lifecycle.ErrConflict, err))
	case errors.Is(err, store.ErrSettingsChanged), errors.Is(err, lifecycle.ErrConflict), errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConflict):
		return failed(err)
	default:
		return failed(errors.New("notification operation failed"))
	}
}

func (s *Server) notificationKinds(c *call) (int, any, error) {
	return http.StatusOK, map[string]any{"kinds": s.Service.Notifications.Definitions()}, nil
}

func (s *Server) notificationChannels(c *call) (int, any, error) {
	v, err := s.Service.Notifications.Channels(c.r.Context())
	return notificationAnswer(http.StatusOK, map[string]any{"channels": v}, err)
}

func (s *Server) notificationChannel(c *call) (int, any, error) {
	v, err := s.Service.Notifications.Channel(c.r.Context(), c.id())
	return notificationAnswer(http.StatusOK, v, err)
}

func (s *Server) createNotificationChannel(c *call) (int, any, error) {
	return s.saveNotificationChannel(c, "", http.StatusCreated)
}

func (s *Server) updateNotificationChannel(c *call) (int, any, error) {
	return s.saveNotificationChannel(c, c.id(), http.StatusOK)
}

func (s *Server) saveNotificationChannel(c *call, id string, status int) (int, any, error) {
	var in notificationChannelRequest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	v, err := s.as(c).SaveNotificationChannel(c.r.Context(), id, in.input())
	return notificationAnswer(status, v, err)
}

func (s *Server) deleteNotificationChannel(c *call) (int, any, error) {
	return notificationAnswer(http.StatusNoContent, nil, s.as(c).DeleteNotificationChannel(c.r.Context(), c.id()))
}

func (s *Server) testNotificationChannel(c *call) (int, any, error) {
	v, err := s.as(c).TestNotificationChannel(c.r.Context(), c.id())
	return notificationAnswer(http.StatusOK, v, err)
}

func (s *Server) notificationRules(c *call) (int, any, error) {
	v, err := s.Service.Notifications.Rules(c.r.Context())
	return notificationAnswer(http.StatusOK, map[string]any{"rules": v, "event_options": notify.RuleEvents()}, err)
}

func (s *Server) notificationRule(c *call) (int, any, error) {
	v, err := s.Service.Notifications.Rule(c.r.Context(), c.id())
	return notificationAnswer(http.StatusOK, v, err)
}

func (s *Server) createNotificationRule(c *call) (int, any, error) {
	return s.saveNotificationRule(c, "", http.StatusCreated)
}

func (s *Server) updateNotificationRule(c *call) (int, any, error) {
	return s.saveNotificationRule(c, c.id(), http.StatusOK)
}

func (s *Server) saveNotificationRule(c *call, id string, status int) (int, any, error) {
	var in notify.RuleInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	v, err := s.as(c).SaveNotificationRule(c.r.Context(), id, in)
	return notificationAnswer(status, v, err)
}

func (s *Server) deleteNotificationRule(c *call) (int, any, error) {
	return notificationAnswer(http.StatusNoContent, nil, s.as(c).DeleteNotificationRule(c.r.Context(), c.id()))
}

func (s *Server) notificationOutbox(c *call) (int, any, error) {
	if c.r.URL.Query().Get("activity") == "true" {
		v, err := s.Service.Notifications.ChannelActivity(c.r.Context())
		return notificationAnswer(http.StatusOK, map[string]any{"messages": v}, err)
	}
	if q := c.r.URL.Query(); q.Has("q") || q.Has("sort") || q.Has("since") || q.Has("after") || q.Has("state") || q.Has("channel") {
		ask, err := notify.ParseOutbox(q)
		if err != nil {
			return answer(nil, err)
		}
		page, err := s.Service.Notifications.OutboxPage(c.r.Context(), q.Get("state"), q.Get("channel"), ask)
		return notificationAnswer(http.StatusOK, map[string]any{"messages": page.Messages, "total": page.Total, "all": page.All, "next": page.Next}, err)
	}
	limit := 0
	if raw := c.r.URL.Query().Get("limit"); raw != "" {
		var err error
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 {
			return failed(fmt.Errorf("%w: limit must be between 1 and 500", lifecycle.ErrInvalid))
		}
	}
	v, err := s.Service.Notifications.Outbox(c.r.Context(), limit)
	return notificationAnswer(http.StatusOK, map[string]any{"messages": v}, err)
}
