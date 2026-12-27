package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// In tenant mode these routes show the alerts of the platform database and the
// settings of their messages. They answer platform administrators only, in
// whichever tenant they are, and never touch a tenant's database.
const (
	installationPath              = "/api/v1/installation"
	installationAlertsPath        = installationPath + "/alerts"
	clearInstallationAlertsPath   = installationAlertsPath + "/clear"
	installationBackupPath        = installationPath + "/backup"
	createInstallationBackupPath  = installationPath + "/backups"
	releaseInstallationPath       = installationPath + "/restore/acknowledge"
	installationChannelKindsPath  = installationPath + "/notification-channel-kinds"
	installationChannelsPath      = installationPath + "/notification-channels"
	installationChannelPath       = installationChannelsPath + "/{id}"
	installationChannelTestPath   = installationChannelPath + "/test"
	installationNotificationsPath = installationPath + "/notification-outbox"
	installationSharedNamesPath   = installationPath + "/shared-names"
	installationConsolePlacePath  = installationPath + "/console-places/{bindingId}"
)

func installationRoute(rt route) bool {
	switch rt.method + " " + rt.path {
	case "GET " + installationAlertsPath, "POST " + clearInstallationAlertsPath,
		"GET " + installationBackupPath, "PUT " + installationBackupPath, "POST " + createInstallationBackupPath, "POST " + releaseInstallationPath,
		"GET " + installationChannelKindsPath, "GET " + installationChannelsPath, "POST " + installationChannelsPath,
		"PUT " + installationChannelPath, "DELETE " + installationChannelPath, "POST " + installationChannelTestPath,
		"GET " + installationNotificationsPath, "GET " + installationSharedNamesPath, "PUT " + installationSharedNamesPath,
		"PUT " + installationConsolePlacePath, "GET " + installationConfirmAgainPath, "PUT " + installationConfirmAgainPath:
		return true
	}
	return false
}

// platformAdmin reports a session of a platform administrator, never a token.
func (c *call) platformAdmin() bool {
	return c.token != "" && c.tenant.ActiveTenantID != "" && c.tenant.PlatformAdmin
}

// onInstallation lets a platform administrator use a handler on the platform
// database. The role in the active tenant does not matter there: the platform
// membership alone grants it, and the role is replaced only for this call.
func (s *Server) onInstallation(handle func(*Server, *call) (int, any, error)) func(*call) (int, any, error) {
	return func(c *call) (int, any, error) {
		if !s.splitEdge() || s.Installation == nil {
			return failed(store.ErrNotFound)
		}
		if !c.platformAdmin() {
			return failed(errForbidden)
		}
		own := *c
		own.user.Role, own.user.TeamGrants = string(authz.Admin), nil
		return handle(s.Installation, &own)
	}
}

type installationAlertView struct {
	alertView
	// NextStep says what to do and Page where in the console. Both fit tenant
	// mode, unlike the general guidance for the same cause.
	NextStep string `json:"nextStep"`
	Page     string `json:"page"`
}

func (s *Server) installationAlerts(c *call) (int, any, error) {
	out, err := s.installationAlertViews(c, "")
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"alerts": out})
}

func (s *Server) installationAlertViews(c *call, state string) ([]installationAlertView, error) {
	alerts, err := store.ListAlertsByState(c.r.Context(), s.db(), state)
	if err != nil {
		return nil, err
	}
	cleared, err := store.ClearedAlerts(c.r.Context(), s.db(), c.user.ID)
	if err != nil {
		return nil, err
	}
	names, err := store.TenantTitles(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	channels, err := s.Service.Notifications.Channels(c.r.Context())
	if err != nil {
		return nil, err
	}
	for _, ch := range channels {
		names[ch.ID] = ch.Name
	}
	out := make([]installationAlertView, 0, len(alerts))
	for _, a := range alerts {
		text := notify.DescribeInstallation(a.Condition)
		code, _, _ := strings.Cut(a.Condition, ":")
		if text.Title == "" {
			text.Title = a.Condition
		}
		v := installationAlertView{NextStep: text.Next, Page: text.Page, alertView: alertView{PageName: text.PageName, ID: a.ID, Severity: text.Severity,
			ObjectType: a.ObjectType, ObjectID: a.ObjectID, ObjectName: text.Object, Title: text.Title, Condition: a.Condition, State: a.State, Message: a.Message,
			Cause:       &causeView{Code: code, Summary: text.Summary, Severity: text.Severity, Evidence: map[string]any{"detail": a.Message}},
			Occurrences: a.Occurrences, OpenedAt: stamp(a.Opened), UpdatedAt: stamp(a.Updated), ClosedAt: stamp(a.Closed)}}
		if v.ObjectName == "" {
			v.ObjectName = names[a.ObjectID]
		}
		if a.State == "open" {
			v.ClearToken = store.AlertRevision(c.user.ID, a)
			v.Cleared = cleared[a.ID] == v.ClearToken
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Server) installationBackup(c *call) (int, any, error) {
	ctx := c.r.Context()
	have, err := backup.ReadInstallation(ctx, s.db())
	manual, manualErr := s.as(c).ConsoleBackupStatus(ctx)
	restored, restoredErr := backup.ReadStatus(ctx, s.db(), s.Clock)
	alerts, alertErr := store.ListAlertsByState(ctx, s.db(), "open")
	if err := errors.Join(err, manualErr, restoredErr, alertErr); err != nil {
		return failed(err)
	}
	out := map[string]any{"lastCopyAt": stamp(have.LastCopy), "convertedAt": stamp(have.Converted), "maxAgeDays": have.MaxAgeDays,
		"manualBackup": manual, "restoredBackupAt": restored.RestoredBackupAt, "quarantined": false, "incomplete": "", "endedDeletions": []backup.EndedDeletion{}}
	for _, a := range alerts {
		switch a.Condition {
		case backup.ConditionRestored:
			out["quarantined"] = true
			ended, err := backup.EndedDeletions(ctx, s.db())
			if err != nil {
				return failed(err)
			}
			out["endedDeletions"] = ended
		case "backup_set_incomplete": // names the tenants
			out["incomplete"] = a.Message
		}
	}
	return ok(out)
}

func (s *Server) setInstallationBackup(c *call) (int, any, error) {
	var in struct {
		MaxAgeDays *int `json:"maxAgeDays"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.MaxAgeDays == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetInstallationBackupLimit(c.r.Context(), *in.MaxAgeDays); err != nil {
		return failed(err)
	}
	return s.installationBackup(c)
}

func (s *Server) installationRoutes() []route {
	const get, post, put, del = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete
	at := func(method, path string, handle func(*Server, *call) (int, any, error)) route {
		return route{method, path, false, "", s.onInstallation(handle), scopePlatform, viaNone}
	}
	return []route{
		at(get, installationAlertsPath, (*Server).installationAlerts),
		at(post, clearInstallationAlertsPath, (*Server).clearAlerts),
		at(get, installationBackupPath, (*Server).installationBackup),
		at(put, installationBackupPath, (*Server).setInstallationBackup),
		at(post, createInstallationBackupPath, (*Server).createBackup),
		at(post, releaseInstallationPath, (*Server).acknowledgeRestore),
		at(get, installationChannelKindsPath, (*Server).notificationKinds),
		at(get, installationChannelsPath, (*Server).notificationChannels),
		at(post, installationChannelsPath, (*Server).createNotificationChannel),
		at(put, installationChannelPath, (*Server).updateNotificationChannel),
		at(del, installationChannelPath, (*Server).deleteNotificationChannel),
		at(post, installationChannelTestPath, (*Server).testNotificationChannel),
		at(get, installationNotificationsPath, (*Server).notificationOutbox),
		at(get, installationSharedNamesPath, (*Server).sharedNames),
		at(put, installationSharedNamesPath, (*Server).decideSharedName),
		at(put, installationConsolePlacePath, (*Server).decideConsolePlace),
	}
}
