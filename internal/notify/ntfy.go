package notify

import (
	"context"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type ntfyKind struct{}

var ntfyTopic = regexp.MustCompile("^[-_A-Za-z0-9]{1,64}$")

func (ntfyKind) Definition() Definition {
	return Definition{ID: "ntfy", Name: "ntfy", Fields: []Field{
		{ID: "url", Label: "HTTPS topic URL", Type: "string", Required: true, Secret: true,
			Hint: "Use the full topic URL on ntfy.sh or your own server. Use a protected topic for certificate information."},
		{ID: "token", Label: "Access token", Type: "string", Secret: true},
		trustedRoots,
	}}
}

func (ntfyKind) reboundSecret(old, next profile) string {
	if next.secrets["token"].IsZero() {
		return ""
	}
	if old.secret("url") != next.secret("url") || setting[string](old, "roots_pem") != setting[string](next, "roots_pem") {
		return "token"
	}
	return ""
}

func (ntfyKind) validate(p profile) error {
	if err := validatePost(p, p.secret("url"), false); err != nil {
		return err
	}
	u, _ := httpsURL(p.secret("url"))
	topic := u.EscapedPath()[strings.LastIndex(u.EscapedPath(), "/")+1:]
	if !ntfyTopic.MatchString(topic) {
		return invalid("url", "must end in an ntfy topic")
	}
	return nil
}

func (ntfyKind) send(ctx context.Context, t transport, p profile, m Message) Result {
	title := mime.BEncoding.Encode("UTF-8", clipUTF8(m.Subject, 480))
	h := http.Header{
		"Content-Type": {"text/plain; charset=utf-8"},
		"Title":        {title}, "Priority": {strconv.Itoa(notificationPriority(m))},
	}
	if link := clickableConsoleURL(m.URL); link != "" {
		h.Set("Click", link)
	}
	auth := "not_required"
	if token := p.secret("token"); token != "" {
		h.Set("Authorization", "Bearer "+token)
		auth = "supplied"
	}
	body := m.plainText()
	if !utf8.ValidString(body) {
		body = strings.ToValidUTF8(body, "�")
	}
	return t.post(ctx, p, m.ID, p.secret("url"), []byte(clipUTF8(body, 4096)), h, auth)
}
