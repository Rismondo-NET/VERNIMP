package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
)

type webhookKind struct{}

func (webhookKind) replaysUnknown() {}

func (webhookKind) reboundSecret(old, next profile) string {
	if old.secret("url") != next.secret("url") {
		return "secret"
	}
	return ""
}

func (webhookKind) Definition() Definition {
	return Definition{ID: "webhook", Name: "HTTPS webhook", Fields: []Field{
		{ID: "url", Label: "HTTPS URL", Type: "string", Required: true, Secret: true},
		{ID: "secret", Label: "Signing secret", Type: "string", Secret: true},
		{ID: "roots_pem", Label: "Trusted CA certificates (PEM)", Type: "pem"},
	}}
}

func (webhookKind) validate(p profile) error {
	if _, err := httpsURL(p.secret("url")); err != nil {
		return invalid("url", "must be an HTTPS URL with no userinfo or fragment")
	}
	_, err := rootPool(setting[string](p, "roots_pem"))
	return err
}

func (webhookKind) send(ctx context.Context, t transport, p profile, m Message) Result {
	body, err := json.Marshal(m)
	if err != nil {
		return Result{}.failed(Parked, "request", "notification_message_invalid", "The webhook message could not be encoded.")
	}
	headers := http.Header{"Content-Type": {"application/json"}}
	ts := strconv.FormatInt(t.clk.Now().Unix(), 10)
	headers.Set("X-Vernimp-Timestamp", ts)
	auth := "not_required"
	if secret := p.secrets["secret"].Reveal(); len(secret) > 0 {
		h := hmac.New(sha256.New, secret)
		h.Write([]byte(ts + "."))
		h.Write(body)
		headers.Set("X-Vernimp-Signature", "sha256="+hex.EncodeToString(h.Sum(nil)))
		auth = "signed"
	}
	return t.post(ctx, p, m.ID, p.secret("url"), body, headers, auth)
}
