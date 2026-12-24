package agent

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
)

// Only the elevated report holds certificate and service details. Match on
// the full leaf digest, never the friendly name, picker text or row number.
type inventoryView struct {
	inventory localInventory
	text      string
	status    Status
	choices   []inventoryChoice
	at        time.Time // end of the inspection
}

type inventoryChoice struct {
	number                          int
	fingerprint, place, destination string
}

func (r localInventory) requestChoices(s Status, now time.Time) []inventoryChoice {
	offer := offeredDestinations(s, now)
	if !s.RequestTracking || !requesttrack.Digest(s.RequestScope) || s.Server == "" || offer == "" || s.RequestStatus == "pending" {
		return nil
	}
	leaves := make([]string, len(r.Certificates))
	for i, c := range r.Certificates {
		leaves[i] = c.Fingerprint
	}
	var choices []inventoryChoice
	requesttrack.Candidates(leaves, r.Discovery.Coverage, r.Discovery.Uses, func(n int, u requesttrack.Use, key string) {
		if offersDestination(offer, key) {
			choices = append(choices, inventoryChoice{n, u.Fingerprint, u.Place, key})
		}
	})
	return choices
}

func (c inventoryChoice) label() string {
	return destinationLabel(c.destination) + "  ·  " + c.place
}

// The installed child returns a bounded selection as its exit status. Only
// a local display reference and two enums fit here. A separate pipe carries the digest.
// This is never a request tag, credential or proof of service identity.
type inventoryDraft uint32

const (
	draftPrefix   = 0x56000000
	draftAdoption = 1 << 23
	draftLifetime = 5 * time.Minute
)

// Keep the wire values independent of picker ordering. Zero means cancel.
var draftServices = [...]string{"", "windows_ldaps", "iis", "rdp_listener", "rdgw", "winrm_https", "sstp", "rds_role"}

func newInventoryDraft(key string, adoption bool) inventoryDraft {
	for i, service := range draftServices {
		if i == 0 || service != key {
			continue
		}
		var b [4]byte
		rand.Read(b[:])
		code := uint32(draftPrefix) | uint32(i)<<20 | binary.LittleEndian.Uint32(b[:])&0xfffff
		if adoption {
			code |= draftAdoption
		}
		return inventoryDraft(code)
	}
	return 0
}

func (d inventoryDraft) destination() string {
	if d>>24 != draftPrefix>>24 {
		return ""
	}
	return draftServices[d>>20&7]
}

func (d inventoryDraft) label() string {
	purpose := "Renewal"
	if d&draftAdoption != 0 {
		purpose = "Adoption"
	}
	return fmt.Sprintf("%s %05X", purpose, d&0xfffff)
}

func (c inventoryChoice) preview(host, certificate string, draft inventoryDraft) [][2]string {
	return [][2]string{
		{"Proposal", draft.label() + "  ·  not sent"},
		{"Computer", host},
		{"Service", c.label()},
		{"Certificate", certificate},
		{"SHA-256", c.fingerprint},
	}
}

const inventoryPromise = "Review it in the tray before you send it. VERNIMP uses the purpose and a digest to find this certificate and service in its latest inspection. No private key is sent."

func (d inventoryDraft) proposal(selection string) string {
	if d == 0 {
		return ""
	}
	if d&draftAdoption != 0 {
		return "adoption:" + selection
	}
	return "renewal:" + selection
}

// Recheck the original tray snapshot on return and at explicit submission.
type draftReview struct {
	draft            inventoryDraft
	host, server     string
	scope, selection string
	opened           time.Time
}

func (r draftReview) available(s Status, now time.Time) bool {
	return requesttrack.Digest(r.selection) && requesttrack.Digest(r.scope) && r.scope == s.RequestScope &&
		r.host == s.Hostname && r.server != "" && r.server == s.Server && s.RequestTracking && s.RequestStatus != "pending" &&
		!now.Before(r.opened) && now.Sub(r.opened) <= draftLifetime &&
		offersDestination(offeredDestinations(s, now), r.draft.destination())
}

// Preselect one immutable service category. No submission or browser action
// is reachable here, including when a previous request needs attention.
func (w *trayWindow) reviewInventory(r draftReview) bool {
	p := &w.panel
	if p.hwnd == 0 || p.browser || p.review.draft != 0 {
		return false
	}
	w.updateStatus()
	s := w.snapshot()
	if p.outcome != sendReady || !r.available(s, w.clock.Now()) || !offersDestination(p.offer, r.draft.destination()) ||
		p.last.host != r.host || p.last.server != r.server {
		return false
	}
	for _, attempt := range p.history.entries {
		if attempt.draft != 0 && attempt.draft.label() == r.draft.label() {
			return false // Never alias two proposals in the visible history.
		}
	}
	p.review, p.reviewExpired, p.choice = r, false, r.draft.destination()
	p.setOffer(p.offer) // Keep the hidden picker in sync for Back after a busy service.
	p.selectPage(statusRequests)
	user32.NewProc("SetFocus").Call(p.back)
	return true
}
