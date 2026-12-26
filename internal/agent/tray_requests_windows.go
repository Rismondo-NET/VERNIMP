package agent

import (
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// requestRow is one request in the list, already in words.
type requestRow struct {
	name, sent, state string
	tone              trayTone
}

type requestView byte

const (
	requestList    requestView = iota
	requestForm                // choose what the certificate is for
	requestReview              // a proposal from the certificates window
	requestResult              // the last send, or one entry of the list
	requestBrowser             // the code for a request in the browser
)

func (p *statusWindow) requestView() requestView {
	switch {
	case p.browser:
		return requestBrowser
	case p.outcome != sendReady || p.history.selected != 0:
		return requestResult
	case p.review.draft != 0:
		return requestReview
	case p.compose:
		return requestForm
	}
	return requestList
}

func (p *statusWindow) latestRow() [2]string {
	label := requestStatusLabel(p.latest)
	if p.latest == "checking" { // Local only, never accepted on the wire.
		label = "Known after the next contact"
	}
	return [2]string{"Latest request", label}
}

// waitingRequest reports a request from this computer that the last contact
// saw waiting. The time is known only for a request from this tray.
func (p *statusWindow) waitingRequest() (since time.Time, waiting bool) {
	for _, a := range p.history.entries {
		if a.tag != "" && a.decision == "pending" {
			return a.at, true
		}
	}
	return time.Time{}, p.latest == "pending"
}

// canCompose reports whether a new request is possible right now.
func (p *statusWindow) canCompose() bool {
	_, waiting := p.waitingRequest()
	return p.availability == sendReady && !waiting
}

func (p *statusWindow) requestContent() (statusContent, pageParts) {
	switch p.requestView() {
	case requestBrowser:
		c := p.last.browserPage(p.code, p.validity)
		if p.code == "" {
			return c, pageParts{actions: []uintptr{p.back}}
		}
		if p.latest != "" && p.latest != "none" {
			c.rows[3] = p.latestRow()
		}
		return c, pageParts{actions: []uintptr{p.codeHelp, p.back}}
	case requestResult:
		return p.resultContent(), p.resultParts()
	case requestReview:
		return p.reviewContent()
	case requestForm:
		return p.formContent()
	}
	return p.listContent()
}

// listContent shows the requests of this Windows sign-in, and either offers a
// new one or says why none is possible.
func (p *statusWindow) listContent() (statusContent, pageParts) {
	c := statusContent{title: "Requests", summary: "What you asked for on this computer."}
	parts := pageParts{list: len(p.requests) > 0}
	if !parts.list {
		c.summary = "No requests are saved for this Windows sign-in."
		if !p.historyKnown {
			c.summary = "This window does not know your earlier requests yet."
		}
		if p.latest != "" && p.latest != "none" {
			c.rows[0] = p.latestRow()
		}
	}
	since, waiting := p.waitingRequest()
	switch {
	case p.availability == sendOlder:
		c.note = "The agent on this computer is too old to send a request. Ask an administrator for an update."
	case p.availability != sendReady:
		c.note = "This computer is not connected to VERNIMP. A new request is possible when it is connected again. Status says what is wrong."
	case waiting && !since.IsZero():
		c.note = "A new request is possible after the decision."
	case waiting:
		c.note = "A request from this computer is waiting for approval. A new one is possible after the decision."
	case parts.list && (p.history.entries[0].decision == "" || p.history.entries[0].decision == "unknown"):
		c.note = "The state of your last request is not known yet. Open it before you send another."
	case parts.list && p.history.entries[0].decision == "declined", !parts.list && p.latest == "declined":
		c.note = "The last request was declined. Ask an administrator why before you send another."
	case !parts.list && p.latest == "approved":
		c.note = "An approval alone installs nothing."
	}
	switch {
	case p.canCompose():
		parts.actions, parts.primary = []uintptr{p.request}, p.request
	case p.availability != sendReady && p.canRequest:
		if p.availability == sendOlder {
			c.note += " You can request it in the browser instead."
		}
		parts.actions = []uintptr{p.browserButton}
	case p.availability != sendReady && p.origin != "":
		c.note += " It isn’t possible in the browser either, because this computer has no valid name in VERNIMP. An administrator can check that under Agents."
	}
	return c, parts
}

// formContent asks one question. Nothing is chosen in advance: a request
// always states what it is for.
func (p *statusWindow) formContent() (statusContent, pageParts) {
	c := statusContent{title: "Request a certificate"}
	c.rows[0] = [2]string{"Computer", p.last.host}
	switch {
	case p.withdrawn():
		c.state, c.tone = "This choice is no longer offered", toneRefused
		c.summary = "Nothing was sent. Go back to see what VERNIMP offers now."
		c.rows[1] = [2]string{"Requested for", destinationLabel(p.choice)}
		return c, pageParts{actions: []uintptr{p.back}}
	case p.availability != sendReady:
		p.outcomeContent(&c, p.availability)
		parts := pageParts{actions: []uintptr{p.back}}
		if p.canRequest {
			parts.actions = append(parts.actions, p.browserButton)
		}
		return c, parts
	}
	c.summary = "An administrator decides. Sending changes nothing on this computer."
	c.note = p.gapText()
	if p.choice == "" {
		c.hint = "Choose what it is for first."
	}
	return c, pageParts{form: true, browser: p.canRequest, cancel: true, actions: []uintptr{p.back, p.send}, primary: p.send}
}

// gapText says why the list names no service and what helps. It states a
// cause only where the service reported one.
func (p *statusWindow) gapText() string {
	switch p.gap {
	case gapServices:
		return "VERNIMP knows no service on this computer that uses a certificate. An administrator can update that with Inspect now in VERNIMP."
	case gapOff:
		return "Suggestions are off for this computer, so the list names no service. An administrator can turn them on in VERNIMP."
	case gapAccount:
		return "Only a local administrator can choose a service here. To choose one, sign in to Windows with such an account."
	case gapStale:
		return "The last contact with VERNIMP is too old to name services. They return after the next one, usually within a minute."
	case gapUnexplained:
		return "The list names no service. Suggestions may be off, or nothing was inspected yet. Ask an administrator."
	}
	return ""
}

func (p *statusWindow) reviewContent() (statusContent, pageParts) {
	c := statusContent{title: "Review the request",
		summary: "Nothing was sent yet. Sending shares the purpose and a digest that identifies the certificate and its service. An administrator decides."}
	c.rows[0] = [2]string{"Computer", p.last.host}
	c.rows[1] = [2]string{"Requested for", destinationLabel(p.review.draft.destination())}
	c.rows[2] = [2]string{"Purpose", p.review.draft.label()}
	if p.withdrawn() {
		c.state, c.tone = "The selection can’t be used", toneRefused
		c.summary = "Nothing was sent. The connection or the certificates changed, or the selection is older than five minutes. Go back and show the certificates again."
		return c, pageParts{actions: []uintptr{p.back}}
	}
	return c, pageParts{cancel: true, actions: []uintptr{p.back, p.send}, primary: p.send}
}

func (p *statusWindow) resultParts() pageParts {
	switch {
	case p.outcome == sendPending:
		return pageParts{}
	case p.outcome == sendUnsupported && p.history.selected == 0 && p.canRequest:
		return pageParts{actions: []uintptr{p.back, p.browserButton}}
	}
	return pageParts{actions: []uintptr{p.back}}
}

func (p *statusWindow) resultContent() statusContent {
	if p.history.selected != 0 {
		return p.trackedContent()
	}
	c := statusContent{title: "Request a certificate"}
	c.rows[0] = [2]string{"Computer", p.last.host}
	c.rows[1] = [2]string{"Requested for", destinationLabel(p.choice)}
	p.outcomeContent(&c, p.outcome)
	if p.latest != "" && p.latest != "none" && c.rows[2][0] == "" {
		c.rows[2] = p.latestRow()
	}
	return c
}

// trackedContent shows one earlier request of this tray.
func (p *statusWindow) trackedContent() statusContent {
	a := p.history.entries[p.history.selected-1]
	c := statusContent{title: destinationLabel(submittedChoice(a.destination)), tone: a.tone()}
	c.state, c.summary = a.guidance(p.checks)
	c.rows[0] = [2]string{"Computer", p.history.host}
	c.rows[1] = [2]string{"Sent", trayTime(a.at)}
	if a.draft != 0 || a.purpose != "" {
		c.rows[2] = [2]string{"Purpose", "Renewal"}
		switch {
		case a.purpose == "adoption":
			c.rows[2][1] = "Adoption"
		case a.purpose == "":
			c.rows[2][1] = a.draft.label()
		}
		if a.decision == "approved" {
			c.summary = "Approval records the decision only. Ask the administrator about the next steps."
		}
	}
	return c
}

// outcomeContent names the result of the last send first, then what is known
// about its cause, and whether anything reached VERNIMP.
func (p *statusWindow) outcomeContent(c *statusContent, state sendResult) {
	c.tone = toneRefused
	switch state {
	case sendPending:
		c.state, c.tone = "Sending the request", toneWaiting
		c.summary = "Waiting for the answer from VERNIMP. You can close this window. The result is kept."
	case sendAccepted:
		c.state, c.tone = "Sent for approval", toneWaiting
		c.summary = "An administrator decides next. Nothing is installed yet. Ask them for the decision."
		if p.latest != "" && p.latest != "none" {
			c.summary = "An administrator decides next. The latest request below may be another one."
		}
	case sendProposalBusy:
		c.state = "The agent is busy"
		c.summary = "Nothing was sent. Go back and show the certificates again."
	case sendBusy:
		c.state = "The agent is busy"
		c.summary = "Nothing was sent. Wait a few seconds, then go back and send the request again."
	case sendUnavailable:
		c.state = "The service could not send"
		c.summary = "Nothing was sent, although the VERNIMP service is running. Try again in a minute or ask an administrator."
		if p.availability == sendOffline {
			c.state = "The service is not available"
			c.summary = "Nothing was sent. Status says what is wrong with the VERNIMP service on this computer."
		}
	case sendIdentity:
		c.state = "VERNIMP did not accept this computer"
		c.summary = "No request was added. Ask an administrator to check this computer in VERNIMP under Agents."
	case sendRefused:
		c.state = "Requests are not allowed here"
		c.summary = "No request was added. Requests may be turned off, or this network address is not approved. Ask an administrator."
	case sendUnsupported:
		c.state = "This server can’t take the request from here"
		c.summary = "No request was added. Ask an administrator about a server update."
		if p.canRequest {
			c.summary = "No request was added. Request it in the browser, or ask an administrator about a server update."
		}
	case sendConflict:
		since, waiting := p.waitingRequest()
		switch {
		case waiting:
			c.state, c.tone = "A request is already waiting", toneWaiting
			c.summary = "It waits for the approval of an administrator. Nothing new was sent, and you do not need to send it again."
			c.rows[2] = [2]string{"Waiting since", "Not known on this computer"}
			if !since.IsZero() {
				c.rows[2][1] = trayTime(since)
			}
		case p.latest != "" && p.latest != "checking" && p.choice != "auto" && !offersDestination(p.offer, p.choice):
			c.state = "This choice is no longer offered"
			c.summary = "No request was added. Go back to see what VERNIMP offers now."
		default:
			c.state = "No request was added"
			c.summary = "A request may already be waiting, or the server may be paused. Wait for the next contact or ask an administrator."
		}
	case sendLimited:
		c.state = "Too many requests"
		c.summary = "No request was added. Wait a few minutes before you send again."
	case sendOffline:
		c.state, c.tone = "Not connected", toneWaiting
		c.summary = "A request needs a connection to VERNIMP. Status says what is wrong."
	case sendOlder:
		c.state = "The agent needs an update"
		c.summary = "The agent on this computer can’t send requests itself. Ask an administrator about an update."
		if p.canRequest {
			c.summary = "The agent on this computer can’t send requests itself. Request it in the browser, or ask an administrator about an update."
		}
	default:
		c.state, c.tone = "The result is unknown", toneUnknown
		c.summary = "VERNIMP may have received this request. Ask an administrator before you send another."
		switch p.latest {
		case "checking":
			c.summary = "VERNIMP may have received this request. Wait for the next contact, then ask before you send another."
		case "none":
			c.summary = "VERNIMP had no request at the last contact. Ask an administrator before you send again."
		case "pending", "approved", "declined":
			c.summary = "VERNIMP may have received this request. The latest request below may be an earlier one. Ask an administrator before you send another."
		}
	}
}

// setHistory fills the list. The text of an entry holds all of it, for
// screen readers.
func (p *statusWindow) setHistory(h trayHistory, now time.Time) {
	var rows []requestRow
	for _, a := range h.entries {
		if a.tag == "" {
			break
		}
		rows = append(rows, a.row(now))
	}
	same := len(rows) == len(p.requests)
	for i := range rows {
		same = same && rows[i] == p.requests[i]
	}
	p.history = h
	if same {
		return
	}
	at, _, _ := traySend.Call(p.list, 0x188, 0, 0) // LB_GETCURSEL
	traySend.Call(p.list, 0x184, 0, 0)             // LB_RESETCONTENT
	p.requests = nil
	for i, row := range rows {
		text := strings.Join([]string{row.name, row.sent, row.state}, ", ")
		n, _, _ := traySend.Call(p.list, 0x180, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text)))) // LB_ADDSTRING
		if n != uintptr(i) {
			break
		}
		p.requests = append(p.requests, row)
	}
	if n := int(int32(at)); n < 0 || n >= len(p.requests) {
		at = 0
	}
	traySend.Call(p.list, 0x186, at, 0) // LB_SETCURSEL
}

// openRequest shows the details of one entry of the list.
func (w *trayWindow) openRequest(i int) {
	p := &w.panel
	if p.page != statusRequests || p.notice.title != "" || p.requestView() != requestList || i < 0 || i >= len(p.requests) {
		return
	}
	a := p.history.entries[i]
	w.stateMu.Lock()
	if a.tag != "" && w.outcome != sendPending && w.history.entries[i].tag == a.tag {
		w.history.selected = i + 1
		w.outcome, w.submittedDestination = a.receipt, a.destination
	}
	w.stateMu.Unlock()
	w.updateStatus()
	if p.history.selected != 0 {
		trayFocus.Call(p.back)
		p.startInView()
	}
}

// leaveRequest returns from a view of the Requests page to the list. A busy
// agent and a withdrawn choice lead back to the form: nothing was sent.
func (w *trayWindow) leaveRequest() {
	p := &w.panel
	view, busy := p.requestView(), p.outcome == sendBusy
	from := p.history.selected
	withdrawn := view == requestForm && p.withdrawn()
	p.browser, p.review = false, draftReview{}
	p.compose = view == requestResult && busy && from == 0 || view == requestBrowser && p.compose || withdrawn
	w.forgetRequestCode()
	w.stateMu.Lock()
	w.outcome = sendReady
	w.history.selected = 0
	w.submittedDestination = ""
	w.stateMu.Unlock()
	// Busy sent nothing. Keep an explicit choice on return, even if it has
	// expired, so the withdrawal guard still runs.
	if !p.compose || withdrawn {
		p.choice = ""
		traySend.Call(p.picker, 0x14e, 0, 0) // CB_SETCURSEL
	}
	w.updateStatus()
	p.selectPage(statusRequests)
	switch {
	case p.compose:
		trayFocus.Call(p.picker)
	case len(p.requests) > 0:
		traySend.Call(p.list, 0x186, uintptr(max(0, from-1)), 0) // LB_SETCURSEL
		trayFocus.Call(p.list)
	default:
		trayFocus.Call(p.nav[statusRequests])
	}
	p.reveal()
}
