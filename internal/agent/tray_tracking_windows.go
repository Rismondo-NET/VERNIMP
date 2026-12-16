package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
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
	w.status = s
	w.stateMu.Unlock()
	w.restoreHistory(ctx, s, name, ownerSID)
	w.stateMu.Lock()
	query := w.history.query(s)
	w.stateMu.Unlock()
	var decisions map[string]string
	if query != "" && sendAvailability(s, w.clock.Now()) == sendReady {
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

func (a trayAttempt) guidance() (string, string) {
	switch a.decision {
	case "pending":
		return "Pending", "Wait for an administrator to review this request. You don’t need to send it again."
	case "approved":
		return "Approved", "No certificate is linked yet. Check with an administrator before sending another request."
	case "defined":
		return "Defined", "An administrator chose a certificate. Issuance hasn’t started."
	case "issuing":
		return "Issuing", "The certificate order is in progress. Installation still needs a separate step."
	case "issued":
		return "Issued", "The certificate is ready. An administrator still needs to pair the destination."
	case "paired":
		return "Paired", "The destination is linked. Delivery hasn’t started."
	case "sending":
		return "Delivering", "Delivery is in progress. Wait for the next check-in."
	case "bound":
		return "Delivered", "The destination was updated. A live match hasn’t been confirmed."
	case "readback":
		return "Read back only", "The configured certificate matched. No live endpoint was checked."
	case "verified":
		return "Verified live", "The last live check matched the certificate fingerprint. Trust is checked separately."
	case "blocked":
		return "Needs attention", "Ask an administrator to review this request before sending another."
	case "changed":
		return "Changed", "The linked destination or delivery changed. Ask an administrator to review it."
	case "declined":
		return "Declined", "Ask an administrator why this request was declined before you send another."
	default:
		if a.receipt == sendAccepted {
			return "Unknown", "Sent for review. Wait for a check-in or ask an administrator for the decision."
		}
		return "Unknown", "Wait for a check-in. If the result stays unknown, ask an administrator before resending."
	}
}

func (a trayAttempt) label() string {
	state, _ := a.guidance()
	// The picker is narrower than the detail row. Keep its one-line label
	// short, retaining the full evidence and next step in the selected row.
	switch a.decision {
	case "verified":
		state = "Live match"
	case "readback":
		state = "Read back"
	case "blocked":
		state = "Stopped"
	}
	return fmt.Sprintf("#%d · %s · %s", a.number, a.at.UTC().Format("2 Jan 15:04 UTC"), state)
}

func (p *statusWindow) setHistory(h trayHistory) {
	if p.history == h {
		return
	}
	p.history = h
	traySend.Call(p.historyPicker, 0x14b, 0, 0) // CB_RESETCONTENT
	add := func(i int, text string) bool {
		index, _, _ := traySend.Call(p.historyPicker, 0x143, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))))
		return index == uintptr(i)
	}
	p.historyReady = false
	if h.entries[0].tag == "" {
		return
	}
	// Only the form needs a placeholder. In the detail view every item
	// is a real submission, and Back returns to the form without a write.
	offset := 0
	if h.selected == 0 {
		if !add(0, "View previous requests…") {
			return
		}
		offset = 1
	}
	for i, a := range h.entries {
		if a.tag == "" {
			break
		}
		if !add(i+offset, a.label()) {
			return
		}
	}
	selected := uintptr(max(0, h.selected-1))
	index, _, _ := traySend.Call(p.historyPicker, 0x14e, selected, 0)
	p.historyReady = index == selected
}

func (w *trayWindow) selectHistory() {
	p := &w.panel
	if !p.historyReady || p.page != statusRequests || p.browser || p.outcome == sendPending || p.review.draft != 0 {
		return
	}
	index, _, _ := traySend.Call(p.historyPicker, 0x147, 0, 0)
	if p.history.selected != 0 {
		index++
	}
	if index == 0 || index > uintptr(len(p.history.entries)) {
		return
	}
	a := p.history.entries[index-1]
	w.stateMu.Lock()
	if a.tag != "" && w.outcome != sendPending && w.history.entries[index-1].tag == a.tag {
		w.history.selected = int(index)
		w.outcome, w.submittedDestination = a.receipt, a.destination
	}
	w.stateMu.Unlock()
	w.updateStatus()
}
