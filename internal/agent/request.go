package agent

import (
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// A request code is a short-lived device proof the server offers on an
// authenticated poll. It lets a person without a VERNIMP session ask an
// administrator for a certificate for this host, and nothing else. It is
// never logged, never part of Status, a URL, argv or the environment.
const (
	requestCodeHeader   = "Vernimp-Request-Code"
	requestCodeLifetime = 10 * time.Minute
)

var requestCodePattern = regexp.MustCompile(`\A[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{10}\z`)

func validRequestCode(code string) bool { return requestCodePattern.MatchString(code) }

// requestCodeValue reads the header of one poll answer. A missing, repeated
// or malformed header means that this server offers no code.
func requestCodeValue(values []string) string {
	if len(values) != 1 || !validRequestCode(values[0]) {
		return ""
	}
	return values[0]
}

// formatRequestCode shows a valid code as two groups of five.
func formatRequestCode(code string) string {
	if !validRequestCode(code) {
		return ""
	}
	return code[:5] + " " + code[5:]
}

// requestCodes holds the latest code of successful polls. The server keeps
// one code until it is used or expires, and a server restart drops every code.
// The local expiry counts from the first poll that returned this code. It is
// an upper bound: a service restart can see an existing code, and the server
// can withdraw it at any time. The agent learns of a use or a server restart
// only from its next poll answer, so until then it still holds and serves the
// old code. Polls follow each other about every 30 to 35 seconds when idle,
// and pause while the agent runs an operation.
type requestCodes struct {
	mu      sync.Mutex
	code    string
	expires time.Time
}

// Only a successful poll supplies a code. Withdraw it on explicit refusal,
// but keep its original deadline across short transport interruptions.
func (r *requestCodes) observePoll(reply Reply, now time.Time) {
	switch reply.Status {
	case http.StatusOK, http.StatusNoContent:
		r.observe(reply.RequestCode, now)
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict:
		r.observe("", now)
	}
}

// observe records the code of a successful poll; an empty code clears it.
// It reports whether the held code changed.
func (r *requestCodes) observe(code string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !validRequestCode(code) {
		changed := r.code != ""
		r.code, r.expires = "", time.Time{}
		return changed
	}
	if code == r.code && now.Before(r.expires) {
		return false
	}
	r.code, r.expires = code, now.Add(requestCodeLifetime)
	return true
}

// current returns the held code until its local expiry.
func (r *requestCodes) current(now time.Time) (string, time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.code == "" || !now.Before(r.expires) {
		r.code, r.expires = "", time.Time{}
		return "", time.Time{}
	}
	return r.code, r.expires
}

// requestCodeMinutes rounds the remaining validity up to whole minutes.
func requestCodeMinutes(expires, now time.Time) int {
	left := expires.Sub(now)
	if left <= 0 {
		return 0
	}
	return int((left + time.Minute - 1) / time.Minute)
}

// What the tray and the Linux CLI say about a request. Only administrators list
// and decide device requests: the requester never sees the outcome, so the text
// sends them to an administrator instead of promising issuance or tracking, or
// suggesting an immediate new attempt. The server refuses a new request with
// HTTP 409 while one with another destination is waiting, or when the chosen
// destination is not offered for the host now. Such a refusal stores nothing
// and leaves the code valid; only a stored request uses it up.
const (
	requestDecision = "An administrator decides on the request. Sending it installs nothing."
	requestNoStatus = "The decision isn’t shown here. If a request is already waiting or was declined, ask an administrator before sending another."
	// requestCodeLag says, as an estimate, how long a used or dropped code can
	// still be shown: until the next poll answer, plus a tray refresh.
	requestCodeLag = "A used code can still be shown until the agent’s next contact with the server, usually within a minute."
)

// requestHostName is the enrolled name that the console shows next to the
// code. The code works only for this host.
func requestHostName(s Status) string {
	if requestHost.MatchString(s.Hostname) {
		return s.Hostname
	}
	return "this host"
}

func requestCodeValidity(expires, now time.Time) string {
	switch n := requestCodeMinutes(expires, now); n {
	case 0:
		return "Expired"
	case 1:
		return "Up to 1 minute"
	default:
		return "Up to " + strconv.Itoa(n) + " minutes"
	}
}
