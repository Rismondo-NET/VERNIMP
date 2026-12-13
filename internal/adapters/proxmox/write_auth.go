package proxmox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

var userName = regexp.MustCompile(`^[A-Za-z0-9._+@-]+@[A-Za-z0-9._-]+$`)

// signIn creates a PMG ticket. This is separate from the certificate mutation
// allowlist and uses one fixed authentication endpoint.
func (c *client) signIn(ctx context.Context, credential string) error {
	user, password, ok := strings.Cut(credential, ":")
	if !ok || !userName.MatchString(user) || password == "" {
		return remote.Errorf(remote.Terminal, "Proxmox Mail Gateway needs a user with realm and a password")
	}
	var data struct {
		Ticket  string          `json:"ticket"`
		CSRF    string          `json:"CSRFPreventionToken"`
		NeedTFA json.RawMessage `json:"NeedTFA"`
	}
	body := []byte(url.Values{"username": {user}, "password": {password}}.Encode())
	defer clear(body)
	if err := c.request(ctx, http.MethodPost, apiRoot+"/access/ticket", "", "application/x-www-form-urlencoded", body, false, &data); err != nil {
		return err
	}
	cookie := http.Cookie{Name: "PMGAuthCookie", Value: data.Ticket}
	if data.Ticket == "" || data.CSRF == "" || cookie.Valid() != nil ||
		strings.ContainsAny(data.CSRF, "\r\n\x00") ||
		(len(data.NeedTFA) != 0 && string(data.NeedTFA) != "false" && string(data.NeedTFA) != "0") {
		return remote.Errorf(remote.Unauthorized, "Proxmox Mail Gateway did not return a usable non-interactive ticket")
	}
	c.ticket, c.csrf = data.Ticket, data.CSRF
	return nil
}
