package scep

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
)

// One list per tenant, plus one on the listener for unassigned attempts.
// No keys from the request, persistent writes or notifications.
type Attempts struct {
	nonempty atomic.Bool
	mu       sync.Mutex
	rows     []DeviceAttempt
}

type AttemptSource struct {
	Source  string    `json:"source"`
	Count   uint64    `json:"count"`
	FirstAt time.Time `json:"firstAt"`
	LastAt  time.Time `json:"lastAt"`
	// Only the last failed proof at this source, never its other attempts.
	// Unauthenticated input stays in memory and out of the API.
	presented string
}

type DeviceAttempt struct {
	Protocol    string          `json:"protocol"`
	ProfileID   string          `json:"profileId,omitempty"`
	Cause       string          `json:"cause"`
	Sources     []AttemptSource `json:"sources"`
	MoreSources bool            `json:"moreSources,omitempty"`
	// Derive the totals and explanation only in the reader's copy.
	Count    uint64    `json:"count"`
	FirstAt  time.Time `json:"firstAt"`
	LastAt   time.Time `json:"lastAt"`
	Message  string    `json:"message"`
	NextStep string    `json:"nextStep"`
}

func (s *Server) stoppedAt(r *http.Request, p Profile, cause string) {
	s.Attempts.record(s.now(), r.RemoteAddr, p.Protocol, p.ID, cause)
}

// Missing counts an unmatched address without retaining the path or label.
func (a *Attempts) Missing(now time.Time, remote, protocol string) {
	if a != nil {
		a.record(now, remote, protocol, "", "address")
	}
}

// Handshake recognizes only server-side errors from crypto/tls or net/http.
// An interrupted read is reported only after the listener saw a ClientHello.
func (a *Attempts) Handshake(now time.Time, remote, reason string) {
	cause := "tls_other"
	switch {
	case reason == "EOF":
		cause = "tls_closed"
	case reason == "client sent an HTTP request to an HTTPS server":
		cause = "plain_http"
	case strings.HasPrefix(reason, "tls: no cipher suite supported by both client and server"):
		cause = "tls_cipher"
	case strings.HasPrefix(reason, InvalidClientSignature):
		cause = "client_key"
	case strings.HasPrefix(reason, "tls: client offered only unsupported versions: "):
		cause = "tls_version"
	case reason == "remote error: tls: bad certificate", reason == "remote error: tls: unknown certificate authority",
		reason == "remote error: tls: expired certificate", reason == "remote error: tls: unknown certificate",
		reason == "remote error: tls: unsupported certificate", reason == "remote error: tls: revoked certificate":
		cause = "server_certificate"
	}
	a.record(now, remote, ProtocolEST, "", cause)
}

const InvalidClientSignature = "tls: invalid signature by the client certificate: "

// KeyFailure records a failed proof, not an authenticated device or profile.
func (a *Attempts) KeyFailure(now time.Time, remote, fingerprint string) {
	a.recordAttempt(now, remote, ProtocolEST, "", "client_key", fingerprint)
}

// FailedKeyProof is only for readers of unassigned attempts. Never infer
// identity, ownership, or a request from a presented public certificate.
func (a *Attempts) FailedKeyProof(fingerprint string, now time.Time) bool {
	if a == nil || fingerprint == "" || !a.nonempty.Load() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, row := range a.rows {
		if row.Cause == "client_key" && row.ProfileID == "" {
			return slices.ContainsFunc(row.Sources, func(src AttemptSource) bool {
				age := now.Sub(src.LastAt)
				return src.presented == fingerprint && age >= 0 && age < 24*time.Hour
			})
		}
	}
	return false
}

func (a *Attempts) record(now time.Time, remote, protocol, profile, cause string) {
	a.recordAttempt(now, remote, protocol, profile, cause, "")
}

func (a *Attempts) recordAttempt(now time.Time, remote, protocol, profile, cause, fingerprint string) {
	peer, err := netip.ParseAddrPort(remote)
	if err != nil {
		return
	}
	source := ratelimit.SourceKey(peer.Addr().String())
	const limit, perProfile, perCause = 50, 8, 32
	a.mu.Lock()
	defer a.mu.Unlock()
	// Keep the most recently touched cause first. One noisy profile can
	// replace its own oldest cause even when the tenant has room to spare.
	var same int
	pos := len(a.rows)
	row := DeviceAttempt{Protocol: protocol, ProfileID: profile, Cause: cause}
	for i, old := range a.rows {
		if old.ProfileID != profile {
			continue
		}
		if old.Protocol == protocol && old.Cause == cause {
			pos, row = i, old
			break
		}
		same++
		if profile != "" && same == perProfile {
			pos = i
			break
		}
	}
	if pos == len(a.rows) {
		if pos < limit {
			a.rows = append(a.rows, DeviceAttempt{})
		} else {
			pos--
		}
	}
	// A scan of unrelated paths cannot evict device key failures. Keep
	// separate counts so a success can retire just one source.
	i := slices.IndexFunc(row.Sources, func(s AttemptSource) bool { return s.Source == source })
	if i < 0 {
		i = len(row.Sources)
		if i == perCause {
			i--
			row.MoreSources = true
		} else {
			row.Sources = append(row.Sources, AttemptSource{})
		}
		row.Sources[i] = AttemptSource{Source: source, FirstAt: now, LastAt: now}
	}
	src := row.Sources[i]
	src.Count++
	if !now.Before(src.LastAt) {
		src.LastAt = now
		src.presented = fingerprint
	}
	if now.Before(src.FirstAt) {
		src.FirstAt = now
	}
	copy(row.Sources[1:i+1], row.Sources[:i])
	row.Sources[0] = src
	copy(a.rows[1:pos+1], a.rows[:pos])
	a.rows[0] = row
	a.nonempty.Store(true)
}

func (a *Attempts) clear(host, protocol, profile string) {
	if a == nil || !a.nonempty.Load() {
		return
	}
	source := ratelimit.SourceKey(host)
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := len(a.rows) - 1; i >= 0; i-- {
		r := &a.rows[i]
		if r.ProfileID != profile || r.Protocol != protocol || r.Cause == "address" {
			continue
		}
		before := len(r.Sources)
		r.Sources = slices.DeleteFunc(r.Sources, func(s AttemptSource) bool { return s.Source == source })
		if len(r.Sources) == 0 {
			a.rows = slices.Delete(a.rows, i, i+1)
		} else if len(r.Sources) < before {
			r.MoreSources = false
		}
	}
	a.nonempty.Store(len(a.rows) != 0)
}

// Recent returns a copy. Callers must restrict it to the profiles the
// session may read, or to platform administrators for the listener.
func (a *Attempts) Recent() []DeviceAttempt {
	a.mu.Lock()
	out := append([]DeviceAttempt{}, a.rows...)
	for i := range out {
		out[i].Sources = slices.Clone(out[i].Sources)
	}
	a.mu.Unlock()
	for i := range out {
		r := &out[i]
		for _, src := range r.Sources {
			if r.Count == 0 || src.FirstAt.Before(r.FirstAt) {
				r.FirstAt = src.FirstAt
			}
			if r.Count == 0 || src.LastAt.After(r.LastAt) {
				r.LastAt = src.LastAt
			}
			r.Count += src.Count
		}
		r.Message, r.NextStep = r.explain()
	}
	slices.SortStableFunc(out, func(a, b DeviceAttempt) int { return b.LastAt.Compare(a.LastAt) })
	return out
}

func (r DeviceAttempt) explain() (string, string) {
	switch r.Cause {
	case "client_key":
		return "The device could not prove it holds the key for its certificate.", "Check that the device signs with the private key of its current certificate. If they match, check the device log."
	case "server_certificate":
		return "The device rejected this server’s certificate.", "Check the server name, the device clock and whether the device trusts the issuing CA."
	case "tls_version":
		return "The device and server have no TLS version in common.", "Enable TLS 1.2 on the device. It is the only version this EST server offers."
	case "tls_cipher":
		return "The device and server could not agree on an encryption method.", "Check which encryption methods the device supports for TLS 1.2 and whether its firmware needs an update."
	case "plain_http":
		return "The device used HTTP on the secure EST port.", "Copy the HTTPS address from the EST profile to the device."
	case "tls_closed":
		return "The connection ended after the device started setting up TLS.", "Check the device log at this time. Confirm the server name and the CA the device trusts."
	case "tls_other":
		return "The secure connection ended before a request arrived.", "Check the device log at this time and confirm the EST port and TLS settings."
	case "address":
		return "No profile matched this address.", "Compare the full address on the device with the profile address, including the port and profile label."
	case "unavailable":
		return "The profile could not accept this request.", "Check the profile status, protocol and registration certificate."
	case "method":
		if r.Protocol == ProtocolEST {
			return "The device used the wrong request method.", "Use POST to enroll or renew and GET to read CA certificates or request options."
		}
		return "The device used the wrong request method.", "Check that the device uses SCEP and the full address shown in this profile."
	case "password":
		return "The device sent no usable enrollment password.", "This can be normal on the first attempt. If it repeats, check the enrollment secret on the device."
	case "content_type":
		return "The request had the wrong content type.", "Send the certificate request as application/pkcs10."
	case "operation":
		return "The SCEP operation was missing or unsupported.", "Check the SCEP address and send one operation per request."
	case "encoding":
		return "The device used an unsupported encoding.", "Send the request without HTTP compression or other content encoding."
	case "size":
		return "The request was too large.", "Check the request size and remove any extra data."
	case "body":
		return "The server could not read the request.", "Check that the device sends the complete message in the expected format."
	case "scep_message":
		return "The server could not read the SCEP message.", "Check that the device uses SCEP with this profile’s address, then start enrollment again."
	case "limit":
		return "Too many requests arrived together.", "Let the device wait for the retry time before trying again."
	case "paused":
		return "Enrollment is paused.", "Check for an update or a restore that still needs attention."
	case "ca":
		return "No CA certificate was available.", "Check the issuing CA and its certificate chain."
	default:
		return "The server could not finish the request.", "Check the server log at this time before trying again."
	}
}
