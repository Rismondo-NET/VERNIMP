package notify

import (
	"context"
	"strings"
)

type teamsKind struct{}

func (teamsKind) Definition() Definition {
	return Definition{ID: "teams", Name: "Microsoft Teams", Fields: []Field{
		{ID: "url", Label: "Workflows webhook URL", Type: "string", Required: true, Secret: true,
			Hint: "In the destination Teams channel, open Workflows and create a flow that posts incoming webhook requests to the channel. Choose Anyone for the trigger, then paste the full HTTPS URL here. Keep the URL private. Anyone with it can trigger the flow. Replace retired Office 365 connector URLs with a Workflows URL."},
		trustedRoots,
	}}
}

func (teamsKind) validate(p profile) error { return validatePost(p, p.secret("url"), true) }

func (teamsKind) send(ctx context.Context, t transport, p profile, m Message) Result {
	return t.postJSON(ctx, p, m, p.secret("url"), teamsPayload(m))
}

func teamsPayload(m Message) any {
	md := strings.NewReplacer("\\", "\\\\", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;", "`", "\\`")
	block := func(text string) map[string]any {
		return map[string]any{"type": "TextBlock", "text": md.Replace(text), "wrap": true}
	}
	title := block(m.Subject)
	title["weight"] = "Bolder"
	body := []map[string]any{title, block(notificationContext(m))}
	if detail := notificationDetails(m); detail != "" {
		body = append(body, block(clipUTF8(detail, 6000)))
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard", "version": "1.2",
	}
	if link := clickableConsoleURL(m.URL); link != "" {
		card["actions"] = []map[string]any{{"type": "Action.OpenUrl", "title": "Open console", "url": link}}
	} else if m.URL != "" {
		body = append(body, block("Console: "+m.URL))
	}
	card["body"] = body
	return map[string]any{"type": "message", "attachments": []map[string]any{{
		"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card,
	}}}
}
