package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
)

// A session number can be reused after logoff. Require the Windows logon
// SID as well as the account and session, even for an administrator.
type historyOwner struct {
	user, logon string
	session     uint32
	admin       bool
}

func (c requestClient) historyOwner() historyOwner {
	return historyOwner{c.user, c.logon, c.session, c.admin}
}

func (o historyOwner) valid() bool {
	return o.user != "" && o.logon != "" && o.session != 0
}

// Match the status snapshot to the service on the other pipe. Only Windows
// supplies the owner. The scope is neither an identity nor an authorization.
func historyScope(s Status) string {
	if s.Hostname == "" || s.Server == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s.Hostname + "\x00" + s.Server))
	return hex.EncodeToString(sum[:])
}

// Deliberately separate from trayAttempt and traySubmission. No selections,
// draft references, credentials or decisions belong in the recovery reply.
type historyReceipt struct {
	Tag, Destination, Purpose string
	At                        int64
	Result                    sendResult
	Number                    uint64
}

type signInHistory struct {
	owner    historyOwner
	receipts []historyReceipt
}

// Owned by the serial submit pipe. With a store, the receipts also survive a
// restart of the service, but never a restart of Windows.
const historySignIns = 32

type serviceHistory struct {
	clock   clock.Clock
	scope   string
	recent  []signInHistory
	store   *historyStore // nil keeps the receipts in memory only
	unsaved bool
}

func newServiceHistory(c clock.Clock, scope string, store *historyStore) *serviceHistory {
	h := &serviceHistory{clock: c, scope: scope, store: store}
	h.load()
	return h
}

func (h *serviceHistory) remember(owner historyOwner, at time.Time, tag, destination, proposal string, result sendResult) {
	if !owner.valid() || !requesttrack.Valid(tag) || (result != sendAccepted && result != sendUnknown) {
		return
	}
	// Copy only the two validated fields, never retain the command buffer.
	r := historyReceipt{Tag: strings.Clone(tag), Destination: strings.Clone(destination), At: at.Unix(), Result: result, Number: 1}
	if proposal != "" {
		if strings.HasPrefix(proposal, "renewal:") {
			r.Purpose = "renewal"
		} else {
			r.Purpose = "adoption"
		}
	}
	h.expire(at)
	entry := signInHistory{owner: owner}
	for i, old := range h.recent {
		if old.owner == owner {
			entry = old
			r.Number = old.receipts[0].Number + 1
			h.recent = slices.Delete(h.recent, i, i+1)
			break
		}
	}
	entry.receipts = append([]historyReceipt{r}, entry.receipts[:min(len(entry.receipts), requesttrack.Limit-1)]...)
	h.recent = append([]signInHistory{entry}, h.recent[:min(len(h.recent), historySignIns-1)]...)
	h.save()
}

func (h *serviceHistory) read(owner historyOwner) []byte {
	for _, entry := range h.recent {
		if entry.owner == owner {
			body, _ := json.Marshal(entry.receipts)
			return body
		}
	}
	return []byte("[]")
}

// validReceipts checks one sign-in's list from the pipe or the state file.
func validReceipts(records []historyReceipt) bool {
	if len(records) > requesttrack.Limit {
		return false
	}
	seen := make(map[string]bool, len(records))
	for i, r := range records {
		if !requesttrack.Valid(r.Tag) || seen[r.Tag] || r.At <= 0 || r.Number == 0 || (i > 0 && records[i-1].Number-1 != r.Number) ||
			(r.Result != sendAccepted && r.Result != sendUnknown) ||
			(r.Destination != "" && (r.Destination == "auto" || destinationLabel(r.Destination) == "")) ||
			(r.Purpose != "" && ((r.Purpose != "renewal" && r.Purpose != "adoption") || !slices.Contains(draftServices[1:], r.Destination))) {
			return false
		}
		seen[r.Tag] = true
	}
	return true
}

func decodeHistory(raw []byte, s Status) (trayHistory, bool) {
	var records []historyReceipt
	if len(raw) > statusLimit || json.Unmarshal(raw, &records) != nil || records == nil {
		return trayHistory{}, false
	}
	// Reject duplicate fields, extra metadata and partial/ambiguous replies.
	canonical, _ := json.Marshal(records)
	if !bytes.Equal(raw, canonical) {
		return trayHistory{}, false
	}
	if !validReceipts(records) {
		return trayHistory{}, false
	}
	h := trayHistory{host: s.Hostname, server: s.Server}
	for i, r := range records {
		h.entries[i] = trayAttempt{tag: r.Tag, at: time.Unix(r.At, 0).UTC(), receipt: r.Result, number: r.Number, destination: r.Destination, purpose: r.Purpose}
	}
	if len(records) != 0 && requesttrack.Tags(h.query(s)) == nil {
		return trayHistory{}, false
	}
	return h, true
}

// Until the first successful read all local attempts are newer than the
// missing receipts. Preserve local references, decisions and selection.
func (h *trayHistory) mergeOlder(recovered trayHistory) {
	if h.host != recovered.host || h.server != recovered.server {
		*h = recovered
		return
	}
	seen := make(map[string]bool, len(h.entries))
	for _, a := range h.entries {
		if a.tag == "" {
			break
		}
		seen[a.tag] = true
	}
	for _, a := range recovered.entries {
		if a.tag == "" || len(seen) == len(h.entries) {
			break
		}
		if !seen[a.tag] {
			h.entries[len(seen)] = a
			seen[a.tag] = true
		}
	}
	// Numbers identify rows in this display only. Rebase provisional local
	// numbers once the service's earlier receipts become available.
	newest := max(h.entries[0].number, recovered.entries[0].number, uint64(len(seen)))
	for i := range len(seen) {
		h.entries[i].number = newest - uint64(i)
	}
}

// Called only by the background reader. Retry a busy pipe on the next
// refresh, even if a local submission has completed in the meantime.
func (w *trayWindow) restoreHistory(ctx context.Context, s Status, name *uint16, ownerSID string) {
	if !s.RequestHistory || !s.RequestTracking || sendAvailability(s, w.clock.Now()) != sendReady || s.Server == "" {
		return
	}
	w.stateMu.Lock()
	needed := !w.historyLoaded && w.outcome != sendPending
	w.stateMu.Unlock()
	if !needed {
		return
	}
	ctx, cancel := clock.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var raw [statusLimit + 1]byte
	n, result := trayExchange(ctx, name, ownerSID, []byte("history:"+historyScope(s)), raw[:])
	if result != sendReady {
		return
	}
	h, ok := decodeHistory(raw[:n], s)
	if !ok {
		return
	}
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	if w.outcome != sendPending {
		w.history.mergeOlder(h)
		w.historyLoaded = true
	}
}
