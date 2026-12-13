package notify

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

type gotifyKind struct{}

func (gotifyKind) Definition() Definition {
	return Definition{ID: "gotify", Name: "Gotify", Fields: []Field{
		{ID: "url", Label: "HTTPS server URL", Type: "string", Required: true,
			Hint: "Use the server base URL, including any reverse-proxy prefix."},
		{ID: "token", Label: "Application token", Type: "string", Required: true, Secret: true},
		trustedRoots,
	}}
}

func (gotifyKind) reboundSecret(old, next profile) string {
	if setting[string](old, "url") != setting[string](next, "url") || setting[string](old, "roots_pem") != setting[string](next, "roots_pem") {
		return "token"
	}
	return ""
}

func (gotifyKind) validate(p profile) error { return validatePost(p, setting[string](p, "url"), false) }

func (gotifyKind) send(ctx context.Context, t transport, p profile, m Message) Result {
	u, err := httpsURL(setting[string](p, "url"))
	if err != nil {
		return Result{}.failed(Parked, "request", "notification_message_invalid", "The Gotify server URL is invalid.")
	}
	body := url.Values{
		"title": {m.Subject}, "message": {m.plainText()},
		"priority": {strconv.Itoa(notificationPriority(m))},
	}
	headers := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	headers.Set("X-Gotify-Key", p.secret("token"))
	return t.post(ctx, p, m.ID, u.JoinPath("message").String(), []byte(body.Encode()), headers, "supplied")
}
