// Package remote is the shared vocabulary for the outcome of a call to an
// external system. ACME, DNS providers and adapters classify their failures
// with it; the engine acts on the class and never on who produced it.
package remote

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Kind classifies a failed external call.
type Kind int

// Kinds. Unknown is the zero value: an unclassified failure of a call that may
// have changed something must be reconciled before it is repeated.
const (
	Unknown      Kind = iota // the call may or may not have taken effect
	Retryable                // definitely not applied; may be repeated later
	Terminal                 // repeating cannot help
	Conflict                 // the target holds something we must not overwrite
	Unauthorized             // the credential was rejected (401/403)
	RateLimited              // the host asked us to back off (429)
)

func (k Kind) String() string {
	switch k {
	case Retryable:
		return "retryable"
	case Terminal:
		return "terminal"
	case Conflict:
		return "conflict"
	case Unauthorized:
		return "unauthorized"
	case RateLimited:
		return "rate_limited"
	}
	return "unknown"
}

// Error is a classified failure. Msg must never contain secrets or text echoed
// from a request body.
type Error struct {
	Kind       Kind
	RetryAfter time.Duration
	Host       string // host:port that answered, for rate-limit pauses
	// Pause is the key that a rate limit pauses, if it is not Host: the host
	// and a digest of what else tells the place apart (see PausedName).
	Pause string
	// Subject names the object whose credential was used when more than one
	// object can reach the same host (two DNS profiles of one provider).
	Subject string
	Msg     string
	Err     error
	// Missing says that the target does not have the object the call was for.
	Missing bool
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Kind, e.Msg, e.Err)
	}
	return fmt.Sprintf("%s: %s", e.Kind, e.Msg)
}

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.Err }

// PauseKey is the key under which a rate limit of this error pauses.
func (e *Error) PauseKey() string {
	if e.Pause != "" {
		return e.Pause
	}
	return e.Host
}

// PausedName is what a person may read of a pause key: the host, without the
// digest that keeps two places of one host apart.
func PausedName(key string) string {
	host, _, _ := strings.Cut(key, "#")
	return host
}

// New builds a classified error.
func New(k Kind, msg string, cause error) *Error { return &Error{Kind: k, Msg: msg, Err: cause} }

// Errorf builds a classified error without a wrapped cause.
func Errorf(k Kind, format string, args ...any) *Error {
	return &Error{Kind: k, Msg: fmt.Sprintf(format, args...)}
}

// Missing builds a classified error for an object that the target does not have.
func Missing(k Kind, format string, args ...any) *Error {
	return &Error{Kind: k, Msg: fmt.Sprintf(format, args...), Missing: true}
}

// As returns the classified error inside err, if any.
func As(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// KindOf returns the class of err; unclassified errors are Unknown.
func KindOf(err error) Kind {
	if e, ok := As(err); ok {
		return e.Kind
	}
	return Unknown
}

// ParseRetryAfter reads a Retry-After header (seconds or HTTP date) relative to
// now. It returns 0 when the value is absent or unusable, and caps absurd waits
// at 24 hours.
func ParseRetryAfter(v string, now time.Time) time.Duration {
	var d time.Duration
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs > int64((24*time.Hour)/time.Second) {
			return 24 * time.Hour
		}
		d = time.Duration(secs) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		d = at.Sub(now)
	}
	return min(max(d, 0), 24*time.Hour)
}

// FromStatus classifies an HTTP status of a failed call. write says whether the
// call could have changed something: for a write, a server error leaves the
// outcome unknown.
func FromStatus(status int, retryAfter string, now time.Time, host, msg string, write bool) *Error {
	e := &Error{Host: host, Msg: fmt.Sprintf("%s: HTTP %d", msg, status)}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		e.Kind = Unauthorized
	case status == http.StatusTooManyRequests:
		e.Kind = RateLimited
		e.RetryAfter = ParseRetryAfter(retryAfter, now)
	case status >= 500:
		if write {
			e.Kind = Unknown
		} else {
			e.Kind = Retryable
		}
		e.RetryAfter = ParseRetryAfter(retryAfter, now)
	default:
		e.Kind, e.Missing = Terminal, status == http.StatusNotFound && !write
	}
	return e
}
