package agent

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
)

// Only this dedicated pipe accepts data. Interactive users get read access
// and FILE_WRITE_DATA, never GENERIC_WRITE (which includes creating another
// pipe instance). The status and request-code pipes remain outbound only.
const (
	submitPipeName = `\\.\pipe\vernimp-agent-send-request`
	submitPipeSDDL = "O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x80000002;;;IU)"
	submitCommand  = "send"
	submitPrefix   = submitCommand + ":"
	submitLimit    = len("check:") + 33*requesttrack.Limit - 1
	submitTimeout  = requestBudget + handOffWait + 8*time.Second
	// handOffWait is how long a request waits for the end of a poll that the
	// server holds. Such an agent is hardly ever idle.
	handOffWait = 8 * time.Second
)

// This ordered vocabulary is also the only source of visible picker text.
// The order belongs to the offer on the wire: "auto" comes first, and it is
// submitted as an empty destination with the plain "send" command. The tray
// lists the same entries in its own order, see destinationChoices.
var trayDestinations = [...]struct{ key, label string }{
	{"auto", "An administrator decides"},
	{"windows_store", "Windows certificate store"},
	{"windows_ldaps", "Active Directory LDAPS"},
	{"iis", "Website in IIS"},
	{"rdp_listener", "Remote Desktop"},
	{"rdgw", "Remote Desktop Gateway"},
	{"winrm_https", "WinRM over HTTPS"},
	{"sstp", "SSTP VPN"},
	{"rds_role", "Remote Desktop Services role"},
}

func destinationLabel(key string) string {
	for _, d := range trayDestinations {
		if d.key == key {
			return d.label
		}
	}
	return ""
}

// destinationChoices returns the picker's keys in display order. The first
// entry stands for no choice. The offer holds a service only when the last
// host inspection could read it. Leaving the choice to an administrator is
// the last entry and the only one without an offer.
func destinationChoices(offer string) []string {
	keys, store := []string{""}, false
	for key := range strings.SplitSeq(offer, ",") {
		switch key {
		case "", "auto":
		case "windows_store":
			store = true
		default:
			keys = append(keys, key)
		}
	}
	if store {
		keys = append(keys, "windows_store")
	}
	return append(keys, "auto")
}

func destinationChoiceLabel(key string) string {
	switch key {
	case "":
		return "Choose…"
	case "auto", "windows_store":
		return destinationLabel(key)
	}
	return destinationLabel(key) + " · found here"
}

// The wire has no value for an administrator's choice. Keep it separate
// from a request without any choice, which the tray never sends.
func wireDestination(choice string) string {
	if choice == "auto" {
		return ""
	}
	return choice
}

func submittedChoice(destination string) string {
	if destination == "" {
		return "auto"
	}
	return destination
}

// Accept only a canonical ordered subset. Missing, malformed, repeated,
// unknown or out-of-order values withdraw all explicit choices.
func destinationOffer(raw string) string {
	if !strings.HasPrefix(raw, "auto,") {
		return ""
	}
	i := 0
	for key := range strings.SplitSeq(raw, ",") {
		for i < len(trayDestinations) && trayDestinations[i].key != key {
			i++
		}
		if i == len(trayDestinations) {
			return ""
		}
		i++
	}
	return raw
}

func offeredDestinations(s Status, now time.Time) string {
	if sendAvailability(s, now) != sendReady || now.Before(s.LastContact) || now.Sub(s.LastContact) > time.Minute {
		return ""
	}
	return destinationOffer(s.RequestDestinations)
}

// offerGap says why the list names no service. The tray tells the person.
type offerGap byte

const (
	gapNone        offerGap = iota
	gapServices             // The store is offered. No inspection found a service.
	gapOff                  // Suggestions are off for this computer.
	gapAccount              // This Windows account can't suggest.
	gapStale                // The last check-in is too old.
	gapUnexplained          // An older service or server gave no reason.
)

func destinationGap(s Status, now time.Time) offerGap {
	offer := offeredDestinations(s, now)
	switch {
	case offer == "auto,windows_store":
		return gapServices
	case offer != "":
		return gapNone
	case now.Before(s.LastContact) || now.Sub(s.LastContact) > time.Minute:
		return gapStale
	case s.RequestOffer == offerOff:
		return gapOff
	case s.RequestOffer == offerAccount:
		return gapAccount
	}
	return gapUnexplained
}

func offersDestination(offer, key string) bool {
	for item := range strings.SplitSeq(offer, ",") {
		if item != "" && item == key {
			return true
		}
	}
	return false
}

// A host-level observation, never evidence that a specific send succeeded.
// The service and the tray both discard stale or unrecognized values.
func requestStatusLabel(state string) string {
	switch state {
	case "none":
		return "No request on record"
	case "pending":
		return "Waiting for approval"
	case "approved":
		return "Approved"
	case "declined":
		return "Declined"
	default:
		return ""
	}
}

func recentRequestStatus(s Status, now time.Time) string {
	if sendAvailability(s, now) != sendReady || now.Before(s.LastContact) || now.Sub(s.LastContact) > time.Minute || requestStatusLabel(s.RequestStatus) == "" {
		return ""
	}
	return s.RequestStatus
}

func trayStatus(s Status, now time.Time, h windows.Handle, allow trayAuthorization) Status {
	s.RequestHistory = false
	s.RequestDestinations = offeredDestinations(s, now)
	s.RequestStatus = recentRequestStatus(s, now)
	if s.RequestTracking || s.RequestDestinations != "" || s.RequestOffer != "" || s.RequestStatus != "" {
		client, err := allow(h)
		if err != nil {
			s.RequestTracking = false
			s.RequestOffer = ""
			s.RequestStatus = ""
		} else if !client.admin && s.RequestDestinations != "" {
			s.RequestOffer = offerAccount
		}
		s.RequestHistory = s.RequestTracking && client.historyOwner().valid()
		if err != nil || !client.admin {
			s.RequestDestinations = ""
		}
	}
	if s.RequestDestinations == "" || !s.RequestTracking {
		s.RequestScope = ""
	}
	return s
}

type sendResult byte

const (
	sendReady sendResult = iota
	sendPending
	sendAccepted
	sendBusy
	sendUnavailable
	sendIdentity
	sendRefused
	sendUnsupported
	sendConflict
	sendLimited
	sendUnknown
	// Local display states only.
	sendOffline
	sendProposalBusy
	sendOlder
)

func sendOutcome(reply Reply) sendResult {
	if reply.Failure == "local_maintenance" {
		return sendUnavailable
	}
	if reply.Failure != "" {
		return sendUnknown
	}
	switch reply.Status {
	case http.StatusAccepted:
		return sendAccepted
	case http.StatusUnauthorized:
		return sendIdentity
	case http.StatusBadRequest, http.StatusForbidden:
		return sendRefused
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return sendUnsupported
	case http.StatusConflict:
		return sendConflict
	case http.StatusTooManyRequests:
		return sendLimited
	default:
		return sendUnknown
	}
}

// An unbuffered handoff, never a queue. Only the polling goroutine touches
// the bridge, at most once per idle interval. Keep the next poll's deadline,
// including the five seconds of bridge overhead allowed by Loop.command.
type traySubmission struct {
	proposal    string
	tag         string
	destination string // empty preserves the original administrator-chooses flow
	answer      chan sendResult
}

func (t traySubmission) offered(s Status, now time.Time) bool {
	if t.destination != "" && !offersDestination(offeredDestinations(s, now), t.destination) {
		return false
	}
	return t.proposal == "" || (s.RequestTracking && requesttrack.Digest(s.RequestScope) &&
		requesttrack.Valid(t.tag) && validProposal(t.destination, t.proposal))
}

type traySubmissions chan traySubmission

// handOff is how long a request may wait for this loop to take it.
func (l *Loop) handOff() time.Duration {
	if l.waitsAtServer() {
		return handOffWait
	}
	return 0
}

func (q traySubmissions) idleWait(l *Loop) func(context.Context, time.Duration) (time.Duration, error) {
	return func(ctx context.Context, delay time.Duration) (time.Duration, error) {
		next := l.clock.Now().Add(delay)
		select {
		case <-ctx.Done():
			return 0, nil
		case <-l.clock.After(delay):
			return 0, nil
		case submission := <-q:
			result := submission.answer
			now := l.clock.Now()
			budget := min(requestBudget, next.Sub(now)-5*time.Second)
			if l.waitsAtServer() { // the pause is short, and the next poll waits for the request
				budget = requestBudget
			}
			if ctx.Err() != nil || budget < time.Second || !now.Before(l.expiry) {
				result <- sendBusy
			} else if !submission.offered(l.Status(), now) {
				result <- sendConflict
			} else {
				reply, err := l.command(Request{Action: "request_certificate", Destination: submission.destination, RequestTags: submission.tag, Proposal: submission.proposal}, budget)
				outcome := sendOutcome(reply)
				if err != nil {
					outcome = sendUnknown
				}
				// Other sessions and restarted trays have no local send time.
				// Withdraw the earlier decision before reporting the result.
				if outcome == sendAccepted || outcome == sendUnknown {
					l.publish(func(s *Status) { s.RequestStatus = "" })
				}
				result <- outcome
				if err != nil {
					// The bridge may have stopped. Use normal service recovery,
					// without replaying the request on the replacement worker.
					return 0, err
				}
			}
			return max(0, next.Sub(l.clock.Now())), nil
		}
	}
}

func createSubmitInstance(name *uint16, sd *windows.SECURITY_DESCRIPTOR, first bool) (windows.Handle, error) {
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(name, flags, windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 42*requesttrack.Limit, uint32(submitLimit), 0, &sa)
}

func (q traySubmissions) serve(ctx context.Context, c clock.Clock, allow trayAuthorization, work func(context.Context) error, handOff func() time.Duration, tracking *requestLookups, status Status, store *historyStore) error {
	history := newServiceHistory(c, historyScope(status), store)
	start := func() (windows.Handle, error) {
		sd, err := windows.SecurityDescriptorFromString(submitPipeSDDL)
		if err != nil {
			return windows.InvalidHandle, err
		}
		return createSubmitInstance(windows.StringToUTF16Ptr(submitPipeName), sd, true)
	}
	return withPipePublisher(ctx, c, start, func(ctx context.Context, h windows.Handle) error {
		return runLocalPipe(ctx, c, h, submitPipeName, submitPipeSDDL, createSubmitInstance, submitTimeout, func(ctx context.Context, h windows.Handle) error {
			return q.serveOne(ctx, h, allow, func(query string) string { return tracking.read(query, c.Now()) }, history, func() <-chan time.Time {
				if d := handOff(); d > 0 {
					return c.After(d)
				}
				return nil
			})
		})
	}, work)
}

func (q traySubmissions) serveOne(ctx context.Context, h windows.Handle, allow trayAuthorization, lookup func(string) string, history *serviceHistory, handOff func() <-chan time.Time) error {
	client, err := allow(h)
	if err != nil {
		return nil
	}
	// Connecting is inert. Reject short messages and ERROR_MORE_DATA too.
	read, cancel := clock.WithTimeout(ctx, 2*time.Second)
	var command [submitLimit]byte
	n, err := pipeIO(read, h, func(op *windows.Overlapped, n *uint32) error {
		return windows.ReadFile(h, command[:], n, op)
	})
	cancel()
	if err != nil || ctx.Err() != nil {
		return nil
	}
	data := string(command[:n])
	if scope, ok := strings.CutPrefix(data, "history:"); ok {
		if history == nil || scope == "" || scope != history.scope || !client.historyOwner().valid() {
			return nil
		}
		history.expire(history.clock.Now())
		return serveStatus(ctx, h, history.read(client.historyOwner()))
	}
	if query, ok := strings.CutPrefix(data, "check:"); ok {
		if lookup == nil || requesttrack.Tags(query) == nil {
			return nil
		}
		return serveStatus(ctx, h, []byte(lookup(query)))
	}
	var tag, destination, proposal string
	if rest, ok := strings.CutPrefix(data, "track:"); ok {
		tag, data, ok = strings.Cut(rest, ":")
		if !ok || !requesttrack.Valid(tag) {
			return nil
		}
	}
	if rest, ok := strings.CutPrefix(data, "propose:"); ok {
		key, value, ok := strings.Cut(rest, ":")
		if !ok || tag == "" || !validProposal(key, value) {
			return nil
		}
		proposal = value
		data = submitPrefix + key
	}
	if data != submitCommand {
		key, ok := strings.CutPrefix(data, submitPrefix)
		if !ok || key == "auto" || destinationLabel(key) == "" {
			return nil
		}
		if !client.admin {
			return serveStatus(ctx, h, []byte{byte(sendRefused)})
		}
		destination = key
	}
	answer := make(chan sendResult, 1)
	result := sendBusy
	var at time.Time
	if history != nil {
		at = history.clock.Now()
	}
	submission := traySubmission{destination: destination, answer: answer, tag: tag, proposal: proposal}
	var wait <-chan time.Time
	if handOff != nil {
		wait = handOff()
	}
	taken := false
	select {
	case q <- submission:
		taken = true
	default:
		if wait != nil {
			select {
			case q <- submission:
				taken = true
			case <-wait:
			case <-ctx.Done():
			}
		}
	}
	if taken {
		select {
		case result = <-answer:
		case <-ctx.Done():
			result = sendUnknown
		}
	}
	if history != nil {
		history.remember(client.historyOwner(), at, tag, destination, proposal, result)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return serveStatus(ctx, h, []byte{byte(result)})
}

// No retries. Once the write begins, loss of a reply is an unknown result.
func sendFromTray(ctx context.Context, name *uint16, ownerSID, destination, tag string) sendResult {
	return sendTrayRequest(ctx, name, ownerSID, destination, tag, "")
}

func validProposal(destination, value string) bool {
	purpose, selection, ok := strings.Cut(value, ":")
	return ok && (requesttrack.Proposal{Purpose: purpose, Selection: selection}).Valid(destination)
}

func sendTrayRequest(ctx context.Context, name *uint16, ownerSID, destination, tag, proposal string) sendResult {
	cmd := []byte(submitCommand)
	if destination != "" {
		if destination == "auto" || destinationLabel(destination) == "" {
			return sendRefused
		}
		cmd = []byte(submitPrefix + destination)
	}
	if proposal != "" {
		if tag == "" || !validProposal(destination, proposal) {
			return sendRefused
		}
		cmd = []byte("propose:" + destination + ":" + proposal)
	}
	if tag != "" {
		if !requesttrack.Valid(tag) {
			return sendRefused
		}
		cmd = []byte("track:" + tag + ":" + string(cmd))
	}
	ctx, cancel := clock.WithTimeout(ctx, submitTimeout+time.Second)
	defer cancel()
	var reply [2]byte
	n, result := trayExchange(ctx, name, ownerSID, cmd, reply[:])
	if result != sendReady {
		return result
	}
	if n != 1 || sendResult(reply[0]) < sendAccepted || sendResult(reply[0]) > sendUnknown {
		return sendUnknown
	}
	return sendResult(reply[0])
}

func checkFromTray(ctx context.Context, name *uint16, ownerSID, query string) map[string]string {
	if requesttrack.Tags(query) == nil {
		return nil
	}
	ctx, cancel := clock.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var reply [42 * requesttrack.Limit]byte
	n, result := trayExchange(ctx, name, ownerSID, []byte("check:"+query), reply[:])
	if result != sendReady {
		return nil
	}
	return requesttrack.Decisions(query, string(reply[:n]))
}

func trayExchange(ctx context.Context, name *uint16, ownerSID string, cmd, reply []byte) (uint32, sendResult) {
	h, err := openServicePipe(name, ownerSID, windows.GENERIC_READ|windows.FILE_WRITE_DATA)
	if errors.Is(err, windows.ERROR_PIPE_BUSY) {
		return 0, sendBusy
	}
	if err != nil {
		return 0, sendUnavailable
	}
	defer windows.CloseHandle(h)
	if ctx.Err() != nil {
		return 0, sendUnavailable
	}
	n, err := pipeIO(ctx, h, func(op *windows.Overlapped, n *uint32) error {
		return windows.WriteFile(h, cmd, n, op)
	})
	runtime.KeepAlive(cmd)
	if err != nil || int(n) != len(cmd) {
		return 0, sendUnknown
	}
	n, err = pipeIO(ctx, h, func(op *windows.Overlapped, n *uint32) error {
		return windows.ReadFile(h, reply[:], n, op)
	})
	if err != nil {
		return 0, sendUnknown
	}
	return n, sendReady
}
