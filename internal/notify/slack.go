package notify

import "context"

type slackKind struct{}

func (slackKind) Definition() Definition {
	return Definition{ID: "slack", Name: "Slack", Fields: []Field{
		{ID: "url", Label: "Incoming webhook URL", Type: "string", Required: true, Secret: true},
		trustedRoots,
	}}
}

func (slackKind) validate(p profile) error { return validatePost(p, p.secret("url"), true) }

func (slackKind) send(ctx context.Context, t transport, p profile, m Message) Result {
	return t.postJSON(ctx, p, m, p.secret("url"), slackPayload(m))
}

func slackPayload(m Message) any {
	textBlock := func(kind, style, text string) map[string]any {
		return map[string]any{"type": kind, "text": map[string]string{"type": style, "text": text}}
	}
	detail := notificationContext(m)
	if explanation := notificationDetails(m); explanation != "" {
		detail += "\n" + explanation
	}
	blocks := []map[string]any{
		textBlock("header", "plain_text", clipUTF8(m.Subject, 150)),
		textBlock("section", "plain_text", clipUTF8(detail, 3000)),
	}
	if link := clickableConsoleURL(m.URL); link != "" {
		blocks = append(blocks, textBlock("section", "mrkdwn", "<"+link+"|Open console>"))
	} else if m.URL != "" {
		blocks = append(blocks, textBlock("section", "plain_text", "Console: "+m.URL))
	}
	return map[string]any{
		"text": notificationContext(m) + " — " + m.Subject, "blocks": blocks, "unfurl_links": false, "unfurl_media": false,
		"mrkdwn": false, "link_names": false,
	}
}
