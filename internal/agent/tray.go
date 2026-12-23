package agent

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

type trayGlyph uint8

const (
	trayOffline trayGlyph = iota
	trayInspect
	trayDelivery
	trayAttention
)

type trayView struct {
	title, summary string
	tone           trayTone
	trayVersion    string
	rows           [6][2]string
	glyph          trayGlyph
	tooltip        string
	detail         string
	// ldapsSetup: a first LDAPS setup is unfinished on this host.
	ldapsSetup bool
}

func describeTray(s Status, now time.Time) trayView {
	glyph, label, explanation := trayState(s, now)
	mode := "Mode unavailable"
	switch consoleMode(s.Mode) {
	case modeInspect:
		mode = "Inspect only"
	case modeDeliver:
		mode = "Delivery allowed"
	}
	policy := "Unavailable"
	switch updatePolicy(s.UpdatePolicy) {
	case "off":
		policy = "Off"
	case "manual":
		policy = "Manual"
	case "automatic":
		policy = "Automatic"
	}
	contact, fullContact := "Never", "Never"
	if !s.LastContact.IsZero() {
		contact = s.LastContact.UTC().Format("2 Jan 15:04")
		fullContact = s.LastContact.UTC().Format("2 Jan 2006, 15:04:05 UTC")
	}
	hostname, server, version := trayValue(s.Hostname), trayValue(s.Server), trayValue(s.Version)
	return trayView{
		title: label, summary: explanation, tone: stateTone(glyph, label), ldapsSetup: s.LdapsSetup != "",
		rows:  [6][2]string{{"This computer", hostname}, {"VERNIMP server", server}, {"Access", mode}, {"Last contact", fullContact}, {"Version", version}, {"Updates", policy}},
		glyph: glyph,
		tooltip: fmt.Sprintf("%s · %s\nHost: %s\nServer: %s\nContact: %s\nAgent: %s",
			label, mode, clipTray(hostname, 16), clipTray(server, 17), contact, clipTray(version, 14)),
		detail: fmt.Sprintf("%s\r\n\r\nHost: %s\r\nWorker server: %s\r\nConsole mode: %s\r\nLast contact: %s\r\nAgent version: %s\r\nAgent update policy: %s",
			explanation, hostname, server, mode, fullContact, version, policy),
	}
}

const (
	statusOverview = iota
	statusConnection
	statusRequests
	statusSystem
)

var statusPages = [...]string{"Status", "Connection", "Requests", "System"}

// trayTone selects the symbol and colour beside the title of a page. The
// title always says the same in words.
type trayTone byte

const (
	toneNone trayTone = iota
	toneSuccess
	toneWaiting
	toneRefused
	toneOffline
	toneUnknown
)

type statusContent struct {
	title, summary string
	tone           trayTone
	hint           string // why the main action is not available yet
	rows           [4][2]string
}

func (v trayView) content(page int, origin string, canRequest bool) statusContent {
	return v.contentWithCode(page, origin, canRequest, "", "")
}

// contentWithCode shows a request code, already in two groups of five, on the
// Requests page. Without a code the page reads as it did before codes existed.
func (v trayView) contentWithCode(page int, origin string, canRequest bool, code, validity string) statusContent {
	host, worker, mode, contact, version, updates := v.rows[0], v.rows[1], v.rows[2], v.rows[3], v.rows[4], v.rows[5]
	c := statusContent{tone: v.tone}
	if v.glyph == trayOffline || v.glyph == trayAttention {
		mode[0] = "Last known access"
	}
	switch page {
	case statusConnection:
		c.title = "Connection"
		c.summary = "The agent on this computer contacts the VERNIMP server by itself. The console opens in your browser."
		if origin == "" {
			origin = "Not configured"
			c.summary = "Ask an administrator to enable Windows agent links in Settings → Console address."
		}
		c.rows = [4][2]string{{"Agent status", v.title}, mode, worker, {"Console", origin}}
	case statusRequests:
		// A code cannot look up a decision. A compatible service can supply
		// the latest status independently on the enrolled host.
		c.title, c.tone = "Request in browser", toneNone
		c.summary = "Sign in to VERNIMP to request a certificate for this host. No request code is available right now."
		c.rows = [4][2]string{host, {"Sign in with", "Your VERNIMP account"}, {"Select", "A consumer in your team"}, {"Approval", "Depends on the request policy"}}
		if origin == "" {
			c.summary = "Open VERNIMP in your browser and choose Requests."
		} else if !canRequest {
			c.summary = "Requests need a valid enrolled host name. Check this host in the console."
		} else if code != "" {
			c.summary = "Enter this code when VERNIMP asks for it, and check that VERNIMP shows this host. An administrator decides."
			c.rows = [4][2]string{host, {"Request code", code}, {"Valid for", validity + ", one use"}, {"Already sent?", "Ask an administrator"}}
		}
	case statusSystem:
		c.title, c.tone = "Agent software", toneNone
		c.summary = "The service keeps running when you close this window."
		version[0] = "Service version"
		c.rows = [4][2]string{version, {"Tray version", trayValue(v.trayVersion)}, updates, host}
		if v.trayVersion != "" && version[1] != "Unknown" && version[1] != v.trayVersion {
			c.tone = toneWaiting
			c.summary = "The versions differ. If the tray doesn’t restart automatically, exit and reopen it."
		} else if v.ldapsSetup {
			c.summary = "Agent updates wait until the first LDAPS setup on this host is finished or undone."
		}
	default:
		c.title, c.summary = v.title, v.summary
		c.rows = [4][2]string{host, mode, contact}
		switch v.glyph {
		case trayDelivery:
			c.summary = "VERNIMP can deliver certificates to this computer."
		case trayInspect:
			c.summary = "VERNIMP can read certificates and bindings here. It can’t change them."
		}
	}
	return c
}

// requestCodeDialog is the fallback when the status window cannot open. It
// carries the same facts as the Requests page.
func requestCodeDialog(host, code, validity string) string {
	return "Request code for " + host + ": " + code + "\r\n\r\nEnter it when VERNIMP asks for it, and check that VERNIMP shows " + host +
		". It works once, for " + strings.ToLower(validity) + ". " + requestCodeLag + "\r\n\r\n" + requestDecision +
		" If a request is already waiting or was declined, ask an administrator before sending another."
}

// A state that resolves by itself is waiting, not a lost connection.
func stateTone(glyph trayGlyph, label string) trayTone {
	switch glyph {
	case trayInspect, trayDelivery:
		return toneSuccess
	case trayAttention:
		return toneRefused
	}
	switch label {
	case "Waiting", "Installing", "Updating", "Connecting":
		return toneWaiting
	}
	return toneOffline
}

func trayState(s Status, now time.Time) (trayGlyph, string, string) {
	// A wrong clock is the reason why contact is overdue.
	if s.Condition != "clock_wrong" && !s.LastContact.IsZero() && now.Sub(s.LastContact) > 15*time.Minute {
		return trayOffline, "Disconnected", "Contact is overdue. The server last answered more than 15 minutes ago."
	}
	switch s.Condition {
	case "connected":
		if !s.LastContact.IsZero() && s.LdapsSetup != "" {
			return trayAttention, "Needs attention", "A first LDAPS setup on this domain controller is unfinished. Retry it in the VERNIMP console. Agent updates wait until it is finished or undone."
		}
		if !s.LastContact.IsZero() {
			if s.Mode == modeDeliver {
				return trayDelivery, "Connected", "Connected to VERNIMP."
			}
			return trayInspect, "Connected", "Connected to VERNIMP."
		}
	case "local_hold":
		return trayAttention, "Needs attention", "A binding is on hold. Review the binding in the VERNIMP console."
	case "operation_refused":
		return trayAttention, "Needs attention", "The agent refused an operation. Review the delivery in the VERNIMP console."
	case "identity_expiring":
		return trayAttention, "Needs attention", "The host identity expires soon. Check enrollment in the VERNIMP console."
	case "identity_expired":
		return trayAttention, "Needs attention", "The host identity expired. Review enrollment in the VERNIMP console."
	case "authentication_refused":
		return trayAttention, "Needs attention", "The server refused authentication. Review the host in the VERNIMP console."
	case "clock_wrong":
		return trayAttention, "Needs attention", "The clock of this computer is " + clock.Off(s.ClockOff()) + " the server’s. Correct the time. The agent then goes on by itself."
	case "server_hold":
		return trayAttention, "Needs attention", "The server has put this host on hold. Review the host in the VERNIMP console."
	case "pending_enrolment":
		return trayOffline, "Waiting", "Waiting for enrollment confirmation in the VERNIMP console."
	case "installing":
		return trayOffline, "Installing", "The service is waiting for installation to finish."
	case "updating_agent":
		return trayOffline, "Updating", "The service is preparing an agent software update."
	case "update_failed":
		return trayAttention, "Needs attention", "The service could not prepare an agent software update."
	case "connecting":
		return trayOffline, "Connecting", "Waiting for a successful poll."
	case "status_unavailable":
		return trayOffline, "Unavailable", "Service status is unavailable. Check that the VERNIMP Agent service is running."
	}
	return trayOffline, "Disconnected", "The worker server is unavailable."
}

func trayValue(value string) string {
	if value == "" {
		return "Unknown"
	}
	return value
}

func clipTray(value string, limit int) string {
	encoded := utf16.Encode([]rune(value))
	if len(encoded) <= limit {
		return value
	}
	end := limit - 1
	if utf16.IsSurrogate(rune(encoded[end-1])) && encoded[end-1] <= 0xdbff {
		end--
	}
	return string(utf16.Decode(encoded[:end])) + "…"
}
