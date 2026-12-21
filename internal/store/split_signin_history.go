package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func (a splitAccount) login(detail string) bool {
	if a.name == "" || a.disabled || a.retired {
		return false
	}
	if a.directory {
		raw, ok := strings.CutPrefix(detail, `{"method":"`+identitysource.Directory+`",`)
		return ok && splitLocalLoginDetail("{"+raw)
	}
	return splitLocalLoginDetail(detail)
}

var confirmationDiagnostic = regexp.MustCompile(`^[0-9]{4,9}$`)

func (a splitAccount) confirmationDenied(action, detail string, ts int64, anonymousAfterSignOut bool) bool {
	if !anonymousAfterSignOut && (a.name == "" || a.role != "admin") {
		return false
	}
	if action == "session.reauthenticate.repeated" || action == "request.denied.repeated" {
		var d struct {
			Count  int64  `json:"count"`
			Since  int64  `json:"since_ms"`
			Source string `json:"source"`
			Until  int64  `json:"until_ms"`
			Window int64  `json:"window_seconds"`
		}
		return json.Unmarshal([]byte(detail), &d) == nil && detail == jsonString(d) &&
			d.Count > 0 && d.Since > 0 && d.Since <= d.Until && d.Until <= ts && d.Window > 0 &&
			splitLocalLoginDetail(jsonString(map[string]string{"source": d.Source}))
	}
	if action == "request.denied" {
		// The HTTP layer also records a rejected confirmation. A revoked
		// browser's next API call is anonymous and returns 401.
		var d struct {
			Method string `json:"method"`
			Path   string `json:"path"`
			Source string `json:"source"`
			Status int    `json:"status"`
		}
		if json.Unmarshal([]byte(detail), &d) != nil || detail != jsonString(d) ||
			!splitLocalLoginDetail(jsonString(map[string]string{"source": d.Source})) {
			return false
		}
		if anonymousAfterSignOut {
			return d.Status == 401 && d.Method == "GET" && strings.HasPrefix(d.Path, "/api/v1/") && len(d.Path) <= 200
		}
		return d.Status == 403 && d.Method == "POST" && (d.Path == "/api/v1/tenant-conversion/sign-out-others" ||
			d.Path == "/api/v1/tenant-conversion" || d.Path == "/api/v1/auth/reauth")
	}
	if action != "session.reauthenticate" || a.disabled || a.retired {
		return false
	}
	if !a.directory {
		return splitLocalLoginDetail(detail)
	}
	var d struct {
		Diagnostic string `json:"aadsts,omitempty"`
		Error      string `json:"error"`
		For        string `json:"for"`
		Method     string `json:"method"`
		Reason     string `json:"reason"`
		Source     string `json:"source"`
	}
	return json.Unmarshal([]byte(detail), &d) == nil && detail == jsonString(d) &&
		d.Method == identitysource.Directory && d.For == "administration" && d.Error == "access_denied" &&
		d.Reason == "sign_in_cancelled" && (d.Diagnostic == "" || confirmationDiagnostic.MatchString(d.Diagnostic)) &&
		splitLocalLoginDetail(jsonString(map[string]string{"source": d.Source}))
}

func (accounts splitAccounts) directoryChange(by, action, id, detail string) bool {
	a, exists := accounts[id]
	if !splitAdminID(id, "usr_") {
		return false
	}
	var d struct{ Username, Role, By, DisplayName, From, To string }
	if json.Unmarshal([]byte(detail), &d) != nil || d.By != identitysource.Directory {
		return false
	}
	if action == "user.created" {
		if exists || id != by || d.DisplayName == "" || !strings.HasPrefix(d.Username, identitysource.Directory+":") ||
			detail != jsonString(map[string]string{"by": identitysource.Directory, "displayName": d.DisplayName, "role": d.Role, "username": d.Username}) {
			return false
		}
		a = splitAccount{name: d.Username, role: d.Role, directory: true}
	} else {
		if by != "system" || !a.directory || a.disabled || d.From != a.role ||
			detail != jsonString(map[string]string{"by": identitysource.Directory, "from": d.From, "to": d.To}) {
			return false
		}
		a.role = d.To
	}
	accounts[id] = a
	return true
}

type splitSignInHistory struct {
	TenantID, Protocol, ClientID, SAMLEntityID, SAMLSigningSHA256, LocalSignIn string
	DirectorySessionMinutes                                                    int
	RoleSources                                                                EntraRoles
	Active, LoginLabelChanged                                                  bool
	active, tested                                                             bool
}

func (h *splitSignInHistory) event(action, detail string) bool {
	switch action {
	case "sign_in.configured":
		var cfg splitSignInHistory
		if json.Unmarshal([]byte(detail), &cfg) != nil || !directoryGroupID(cfg.TenantID) ||
			(cfg.Protocol != SignInProtocolSAML && cfg.Protocol != SignInProtocolOIDC) || cfg.Active && !h.active {
			return false
		}
		expected := map[string]any{
			"tenantId": cfg.TenantID, "protocol": cfg.Protocol, "localSignIn": cfg.LocalSignIn,
			"directorySessionMinutes": cfg.DirectorySessionMinutes, "roleSources": cfg.RoleSources,
			"active": cfg.Active, "loginLabelChanged": cfg.LoginLabelChanged,
		}
		if cfg.Protocol == SignInProtocolSAML {
			expected["samlEntityId"], expected["samlSigningSHA256"] = cfg.SAMLEntityID, cfg.SAMLSigningSHA256
		} else {
			expected["clientId"] = cfg.ClientID
		}
		if detail != jsonString(expected) {
			return false
		}
		cfg.active = cfg.Active
		*h = cfg
		return true
	case "sign_in.tested":
		h.tested = true
	case "sign_in.credential_activated":
		if !h.tested || detail != jsonString(map[string]string{"localSignIn": h.LocalSignIn}) {
			return false
		}
		h.active = true
		return true
	case "sign_in.deactivated":
		h.active = false
	case "sign_in.credential_prepared", "sign_in.credential_discarded":
		h.tested = false
	default:
		return false
	}
	return detail == "{}" && h.TenantID != ""
}

// Compare the last audited policy to the source before it moves. The
// original journal stays in the tenant but no issuer credentials do.
func (h splitSignInHistory) match(ctx context.Context, tx *sql.Tx) bool {
	if h.TenantID == "" || inactiveCheck(ctx, tx, `SELECT role='tenant' FROM main.database_role`) {
		return inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.sign_in_settings)`)
	}
	s, err := GetSignInSettings(ctx, tx)
	if s.Protocol == SignInProtocolSAML {
		certs, err := pki.ParseCertificatesPEM([]byte(s.SAMLSigningCertificate))
		if err != nil || len(certs) != 1 || h.SAMLSigningSHA256 != pki.Fingerprint(certs[0]) {
			return false
		}
	}
	roles := s.Roles
	if roles == nil {
		roles = &EntraRoles{AppRoles: true, Groups: []GroupRole{}}
	}
	return err == nil && h.active && s.Active && h.TenantID == s.TenantID && h.Protocol == s.Protocol &&
		h.DirectorySessionMinutes == s.SessionMinutes && h.LocalSignIn == s.LocalSignIn && reflect.DeepEqual(h.RoleSources, *roles) &&
		(h.Protocol == SignInProtocolSAML && h.SAMLEntityID == s.SAMLEntityID || h.Protocol == SignInProtocolOIDC && h.ClientID == s.ClientID)
}
