package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
)

type trayAttempt struct {
	draft                      inventoryDraft // local proposal reference only, never sent or polled
	purpose                    string         // recovered proposal, without the original local reference
	tag, destination, decision string
	at                         time.Time
	receipt                    sendResult
	number                     uint64
}

type trayHistory struct {
	host, server string
	entries      [requesttrack.Limit]trayAttempt
	selected     int // one-based, zero for composing or an untracked result
}

func newTrayTag() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (h *trayHistory) add(host, server string, a trayAttempt) {
	if h.host != host || h.server != server {
		*h = trayHistory{host: host, server: server}
	}
	a.number = h.entries[0].number + 1
	copy(h.entries[1:], h.entries[:len(h.entries)-1])
	h.entries[0] = a
	h.selected = 1
}

func (h trayHistory) query(s Status) string {
	if !s.RequestTracking || s.Hostname != h.host || s.Server != h.server {
		return ""
	}
	var tags []string
	for _, a := range h.entries {
		if a.tag == "" {
			break
		}
		tags = append(tags, a.tag)
	}
	return strings.Join(tags, ",")
}

// Refresh from the background status reader only. A lost pipe or failed
// poll withdraws decisions. A concurrent send cannot inherit a prior result.
func (w *trayWindow) refreshHistory(ctx context.Context, s Status, name *uint16, ownerSID string) {
	// Publish a new host and its empty history together. A failed status
	// read retains the previous scope and only withdraws decisions.
	w.stateMu.Lock()
	if s.Hostname != "" && s.Server != "" && (w.history.host != s.Hostname || w.history.server != s.Server) {
		w.history = trayHistory{host: s.Hostname, server: s.Server}
		w.historyLoaded = false
		w.submittedAt = time.Time{}
		w.submittedDestination = ""
		if w.outcome != sendPending {
			w.outcome = sendReady
		}
	}
	if len(w.reread) > 0 {
		s.ADCSConsent = "" // The consent page closed during this read.
	}
	w.status = s
	w.stateMu.Unlock()
	w.restoreHistory(ctx, s, name, ownerSID)
	w.stateMu.Lock()
	query := w.history.query(s)
	w.stateMu.Unlock()
	var decisions map[string]string
	if query != "" && requestChecks(s, w.clock.Now()) {
		decisions = checkFromTray(ctx, name, ownerSID, query)
	}
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	for i, a := range w.history.entries {
		if a.tag == "" {
			break
		}
		w.history.entries[i].decision = decisions[a.tag]
	}
}

// guidance names the state of a request and what to do next. Only what
// VERNIMP confirmed counts. checks says whether the service still offers to
// read the state of requests.
func (a trayAttempt) guidance(checks bool) (string, string) {
	switch a.decision {
	case "pending":
		return "Waiting for approval", "An administrator decides on this request. You do not need to send it again."
	case "approved":
		return "Approved", "No certificate is linked yet. Ask an administrator before you send another request."
	case "defined":
		return "Certificate chosen", "An administrator chose a certificate. It has not been ordered yet."
	case "issuing":
		return "Being issued", "The certificate is ordered. Installing it is a separate step."
	case "issued":
		return "Issued", "The certificate is ready. An administrator still has to choose where it goes."
	case "paired":
		return "Place chosen", "The certificate has its place on this computer. The delivery has not started."
	case "sending":
		return "Being delivered", "The delivery is in progress. Wait for the next contact."
	case "bound":
		return "Delivered", "The certificate is installed. VERNIMP has not confirmed yet that visitors receive it."
	case "readback":
		return "Installed", "The certificate is set on this computer. VERNIMP did not check what visitors receive."
	case "verified":
		return "In use", "VERNIMP connected to the service and received this certificate. Whether visitors trust it is checked separately."
	case "blocked":
		return "Needs attention", "Ask an administrator to check this request before you send another."
	case "changed":
		return "Changed", "The place or the delivery of this certificate changed. Ask an administrator to check it."
	case "declined":
		return "Declined", "An administrator declined this request. Ask why before you send another."
	default:
		if !checks {
			state := "Decision unknown"
			if a.receipt == sendAccepted {
				state = "Sent"
			}
			return state, "The agent does not offer to check requests at the moment. This window checks again when it does. Until then, ask an administrator before you send it again."
		}
		if a.receipt == sendAccepted {
			return "Sent", "VERNIMP received the request. This window checks its state at each contact. If none appears, ask an administrator before you send it again."
		}
		return "Decision unknown", "Wait for the next contact. If the state stays unknown, ask an administrator before you send it again."
	}
}

func (a trayAttempt) tone() trayTone {
	switch a.decision {
	case "verified":
		return toneSuccess
	case "blocked", "changed", "declined":
		return toneRefused
	case "", "unknown":
		return toneUnknown
	}
	return toneWaiting
}

func (a trayAttempt) row(now time.Time) requestRow {
	sent := "Sent " + a.at.In(time.Local).Format("2 Jan 2006")
	if day := a.at.In(time.Local); day.Format(time.DateOnly) == now.In(time.Local).Format(time.DateOnly) {
		sent = "Sent today, " + day.Format("15:04")
	}
	state, _ := a.guidance(true) // The name of a state is the same either way.
	return requestRow{name: destinationLabel(submittedChoice(a.destination)), sent: sent, state: state, tone: a.tone()}
}

// requestChecks says whether this tray reads the state of its requests now:
// only while the service offers it and can send.
func requestChecks(s Status, now time.Time) bool {
	return s.RequestTracking && sendAvailability(s, now) == sendReady
}
