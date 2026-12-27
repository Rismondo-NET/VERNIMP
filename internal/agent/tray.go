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

// Conditions that only the tray itself sets. The service never sends them.
const (
	conditionReading = "status_reading"
	conditionStopped = "service_stopped"
	conditionSilent  = "status_unavailable" // Windows says that the service runs
	conditionUnknown = "service_unknown"
)

// trayWay is the one step that helps in a state. A state that ends by itself
// has none.
type trayWay byte

const (
	wayNone trayWay = iota
	wayConsole
	wayServices
)

const statusRows = 9
const consentLabel = "Certificate requests to AD CS"

func consentWords(value string) (state, action string) {
	switch value {
	case "on":
		return "allowed", "Stop allowing…"
	case "off":
		return "not allowed", "Allow…"
	default:
		return "unknown", "Review…"
	}
}

type trayView struct {
	state, summary string
	tone           trayTone
	way            trayWay
	host, server   string
	rows           [statusRows][2]string
	glyph          trayGlyph
	tooltip        string
	detail         string
}

// describeTray puts the status of the service into words. tray is the
// version of the running tray, or empty for the report on the command line.
func describeTray(s Status, tray string, now time.Time) trayView {
	v := trayState(s, now)
	v.host, v.server = trayValue(s.Hostname), trayValue(s.Server)
	access, short := "Not known yet", "access unknown"
	switch consoleMode(s.Mode) {
	case modeInspect:
		access, short = "VERNIMP can read certificates, not change them", "reads only"
	case modeDeliver:
		access, short = "VERNIMP can deliver certificates", "can deliver"
	}
	label := "Access"
	if v.tone != toneSuccess {
		label = "Last known access"
	}
	contact, shortContact := "None yet", "None yet"
	silent := false // Without an answer of the service nothing else is known.
	switch s.Condition {
	case conditionReading, conditionStopped, conditionSilent, conditionUnknown:
		contact, shortContact, silent = "Unknown", "Unknown", true
	}
	if !s.LastContact.IsZero() {
		contact, shortContact = trayTime(s.LastContact), s.LastContact.In(time.Local).Format("2 Jan, 15:04")
	}
	version := trayValue(s.Version)
	if s.Version != "" {
		switch updatePolicy(s.UpdatePolicy) {
		case "off":
			version += ", updates are off"
		case "manual":
			version += ", an administrator starts updates"
		case "automatic":
			version += ", updates by itself"
		}
	}
	n := 0
	row := func(name, value string) {
		v.rows[n] = [2]string{name, value}
		n++
	}
	row("Computer", v.host)
	if !silent || access != "Not known yet" {
		row(label, access)
	}
	if !silent || s.Server != "" {
		row("Server", v.server)
	}
	// The page and the menu open this address, so it can be checked first.
	switch origin := consoleOrigin(s.ConsoleURL); {
	case s.Version == "":
	case origin != "":
		row("Console address", origin)
	case s.ConsoleURL == "":
		row("Console address", "Not set. An administrator enters it in VERNIMP under Settings, Console address.")
	default:
		row("Console address", "Can’t be used. An administrator checks it in VERNIMP under Settings, Console address.")
	}
	if !silent || !s.LastContact.IsZero() {
		row("Last contact", contact)
	}
	if !silent || s.Version != "" {
		row("Version", version)
	}
	if tray != "" && s.Version != "" && tray != s.Version {
		row("Tray version", tray+", differs from the service. If this tray does not restart by itself, exit it and open it again.")
	}
	if s.LdapsSetup != "" && !strings.Contains(v.summary, "LDAPS") {
		row("Updates wait", "The first LDAPS setup on this computer has to be finished or undone first.")
	}
	if tray != "" {
		state, _ := consentWords(s.ADCSConsent)
		row(consentLabel, strings.ToUpper(state[:1])+state[1:])
	}
	v.tooltip = fmt.Sprintf("%s · %s\nComputer: %s\nServer: %s\nContact: %s\nVersion: %s",
		v.state, short, clipTray(v.host, 14), clipTray(v.server, 14), shortContact, clipTray(trayValue(s.Version), 12))
	var detail strings.Builder
	detail.WriteString(v.state)
	if v.summary != "" {
		detail.WriteString("\r\n" + v.summary)
	}
	detail.WriteString("\r\n")
	for _, r := range v.rows[:n] {
		detail.WriteString("\r\n" + r[0] + ": " + r[1])
	}
	v.detail = detail.String()
	return v
}

// trayTime writes a time like the console, in the time zone of this computer.
func trayTime(at time.Time) string { return at.In(time.Local).Format("2 Jan 2006, 15:04") }

const (
	statusOverview = iota
	statusCertificates
	statusRequests
)

var statusPages = [...]string{"Status", "Certificates", "Requests"}

// trayTone selects the symbol and colour of a state. The words beside it
// always say the same.
type trayTone byte

const (
	toneNone trayTone = iota
	toneSuccess
	toneWaiting
	toneRefused
	toneEnded
	toneUnknown
)

type statusContent struct {
	title   string
	state   string // in words, beside the symbol of the tone
	tone    trayTone
	summary string
	note    string // below the summary, or below the list or question of a page
	hint    string // why the main action is not available yet
	rows    [statusRows][2]string
}

func (v trayView) statusPage() statusContent {
	return statusContent{title: "Status", state: v.state, tone: v.tone, summary: v.summary, rows: v.rows}
}

// certificatesPage says why Windows asks for an administrator before it asks.
func certificatesPage() statusContent {
	return statusContent{title: "Certificates",
		summary: "Shows which certificates this computer has and which services use them.",
		note:    "Windows asks for an administrator, because only administrators can read the settings of IIS, Remote Desktop and the other services. Nothing is changed or sent."}
}

// browserPage accompanies a request in the browser. It shows the request code,
// already in two groups of five, while the service serves one.
func (v trayView) browserPage(code, validity string) statusContent {
	c := statusContent{title: "Request in the browser",
		summary: "Sign in to VERNIMP to request a certificate for this computer. No request code is available right now."}
	c.rows[0] = v.rows[0]
	if code == "" {
		c.rows[1] = [2]string{"Sign in with", "Your VERNIMP account"}
		c.rows[2] = [2]string{"Select", "A system of your team"}
		c.rows[3] = [2]string{"Approval", "Depends on the rules for requests"}
		return c
	}
	c.summary = "Enter this code when VERNIMP asks for it, and check that VERNIMP shows this computer. An administrator decides."
	c.rows[1] = [2]string{"Request code", code}
	c.rows[2] = [2]string{"Valid for", validity + ", one use"}
	c.rows[3] = [2]string{"Already sent?", "Ask an administrator"}
	return c
}

// requestCodeDialog is the text of "About this code…". It carries the same
// facts as the page.
func requestCodeDialog(host, code, validity string) string {
	return "Request code for " + host + ": " + code + "\r\n\r\nEnter it when VERNIMP asks for it, and check that VERNIMP shows " + host +
		". It works once, for " + strings.ToLower(validity) + ". " + requestCodeLag + "\r\n\r\n" + requestDecision +
		" If a request is already waiting or was declined, ask an administrator before sending another."
}

// trayState says what happened, what still works and, where the person can
// help, the next step.
func trayState(s Status, now time.Time) trayView {
	attention := func(summary string) trayView {
		return trayView{glyph: trayAttention, tone: toneRefused, state: "Needs attention", summary: summary, way: wayConsole}
	}
	waiting := func(state, summary string, way trayWay) trayView {
		return trayView{glyph: trayOffline, tone: toneWaiting, state: state, summary: summary, way: way}
	}
	disconnected := func() trayView {
		text := "This computer has not reached VERNIMP yet. The agent keeps trying."
		if !s.LastContact.IsZero() {
			text = "No contact since " + trayTime(s.LastContact) + ". Certificates stay in use and the agent keeps trying."
		}
		if s.Server != "" {
			text += " If it lasts, check the way to " + s.Server + "."
		}
		return waiting("Not connected", text, wayNone)
	}
	// The local causes and a wrong clock explain why contact is overdue.
	switch s.Condition {
	case conditionReading:
		return waiting("Reading the status", "Asking the VERNIMP service on this computer.", wayNone)
	case conditionStopped:
		if reason, ok := stopReasonOf(s.StopExit); ok {
			// Windows starts the service again by itself, so the repair is the only step.
			return trayView{glyph: trayAttention, tone: toneRefused, state: "Service stopped", way: wayNone,
				summary: "The VERNIMP service on this computer stopped because " + reason.cause + ". Certificates stay in use, but nothing is renewed here. " + reason.step + " Windows then starts the service by itself."}
		}
		return trayView{glyph: trayAttention, tone: toneRefused, state: "Service stopped", way: wayServices,
			summary: "The VERNIMP service on this computer is not running, so nothing is renewed here. Certificates stay in use. Start “VERNIMP Agent” in Windows services."}
	case conditionSilent:
		return trayView{glyph: trayAttention, tone: toneRefused, state: "No answer from the service", way: wayServices,
			summary: "The VERNIMP service on this computer runs, but does not answer. Certificates stay in use. If this stays for a minute, restart “VERNIMP Agent” in Windows services."}
	case conditionUnknown:
		return trayView{glyph: trayAttention, tone: toneRefused, state: "No answer from the service", way: wayServices,
			summary: "The tray can’t tell whether the VERNIMP service on this computer runs. Certificates stay in use. If this stays for a minute, check “VERNIMP Agent” in Windows services."}
	case "clock_wrong":
		v := attention("The clock of this computer is " + clock.Off(s.ClockOff()) + " the server’s. Certificates stay in use, but nothing is renewed here. Correct the time. The agent then goes on by itself.")
		v.way = wayNone
		return v
	}
	if !s.LastContact.IsZero() && now.Sub(s.LastContact) > 15*time.Minute {
		return disconnected()
	}
	switch s.Condition {
	case "connected":
		if s.LastContact.IsZero() {
			return disconnected()
		}
		if s.LdapsSetup != "" {
			return attention("The first LDAPS setup on this domain controller is not finished. Agent updates wait until it is finished or undone. Try it again in VERNIMP.")
		}
		v := trayView{glyph: trayInspect, tone: toneSuccess, state: "Connected", way: wayConsole}
		if s.Mode == modeDeliver {
			v.glyph = trayDelivery
		}
		return v
	case "local_hold":
		return attention("A delivery to this computer is on hold. Certificates stay in use. Check the delivery in VERNIMP.")
	case "operation_refused":
		return attention("VERNIMP wanted to change a certificate here, but this computer did not allow it. Certificates stay in use. Check the delivery in VERNIMP.")
	case "identity_expiring":
		return attention("The proof of identity of this agent expires soon. The agent still works. Check this computer in VERNIMP under Agents.")
	case "identity_expired":
		return attention("The proof of identity of this agent has expired, so VERNIMP does not accept this computer. Certificates stay in use, but nothing is renewed here. Check this computer in VERNIMP under Agents.")
	case "authentication_refused":
		return attention("VERNIMP does not accept the sign-in of this computer. Certificates stay in use, but nothing is renewed here. Check this computer in VERNIMP under Agents.")
	case "server_hold":
		return attention("This computer is on hold in VERNIMP. Certificates stay in use, but nothing is renewed here. Check this computer in VERNIMP under Agents.")
	case "update_failed":
		return attention("The agent could not prepare its update and keeps working with its present version. Check the update in VERNIMP under Agents.")
	case "pending_enrolment":
		return waiting("Waiting for approval", "An administrator confirms this computer in VERNIMP under Agents. The agent then goes on by itself.", wayConsole)
	case "installing":
		return waiting("Installing", "The agent waits until its installation is finished, and then starts by itself.", wayNone)
	case "updating_agent":
		return waiting("Updating", "The agent prepares its update and comes back by itself. Certificates stay in use.", wayNone)
	case "connecting":
		return waiting("Connecting", "The agent contacts VERNIMP. Certificates stay in use.", wayNone)
	}
	return disconnected()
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
