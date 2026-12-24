// Package cause is how a failure, a parked job or an alert is told to the
// operator: a stable code, one sentence in plain words, and the evidence as
// separate fields. The free text an error carries stays for logs and for readers
// that already use it; nothing here parses it.
//
// A cause is attached where it is known, as a typed error (Coded, or any error
// with a Cause method). What nothing attached is classified from what the remote
// call reports, and says no more than that.
package cause

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Codes. They are stable: a console may switch on them, and they are never
// renamed or reused.
const (
	ServedOtherCertificate = "served_other_certificate"
	EndpointNotObservable  = "endpoint_not_observable"
	CredentialRejected     = "credential_rejected"
	DeviceUnreachable      = "device_unreachable"
	DeviceRateLimited      = "device_rate_limited"
	DeviceRefused          = "device_refused"
	DeviceStateChanged     = "device_state_changed"
	DeviceIdentityChanged  = "device_identity_changed"
	DeviceSharedByProfiles = "device_shared_by_profiles"
	ApprovalMissing        = "approval_missing"
	VersionExpired         = "version_expired"
	RolledBackByAdmin      = "rolled_back_by_administrator"
	RollbackNotForDelivery = "rollback_not_for_this_delivery"
	RollbackPlacesChanged  = "rollback_places_changed"
	RollbackFailed         = "rollback_failed"
	Failed                 = "failed"
	Parked                 = "parked"
	EndpointNotAllowed     = "endpoint_not_allowed"
	AuditChain             = "audit_chain"
	IssuanceFailed         = "issuance_failed"
	Expiring               = "expiring"
	ChainProblem           = "chain_problem"
	NameMismatch           = "name_mismatch"

	DestinationAddressesPending = "destination_addresses_pending"
	NotificationChannelUnusable = "notification_channel_unusable"
)

// Cause is a code and the evidence for it. Evidence keys are camelCase and hold
// plain values: a host and port, a fingerprint, a status, an identifier.
type Cause struct {
	Code     string
	Evidence map[string]any
}

// Causer is implemented by an error that knows its cause.
type Causer interface{ Cause() Cause }

// Coded attaches a cause to an error. Error and Unwrap are the wrapped error's,
// so classification and logs see what they saw before.
type Coded struct {
	C   Cause
	Err error
}

// Error implements error.
func (c *Coded) Error() string { return c.Err.Error() }

// Unwrap implements errors.Unwrap.
func (c *Coded) Unwrap() error { return c.Err }

// Cause implements Causer.
func (c *Coded) Cause() Cause { return c.C }

// With wraps err with a cause.
func With(err error, code string, evidence map[string]any) error {
	return &Coded{C: Cause{Code: code, Evidence: evidence}, Err: err}
}

// Of is the cause of an error: the one an error in its chain carries, else what
// the classification of a remote failure says, else Failed.
func Of(err error) Cause {
	if err == nil {
		return Cause{}
	}
	var c Causer
	if errors.As(err, &c) {
		if got := c.Cause(); got.Code != "" {
			return got
		}
	}
	if e, ok := remote.As(err); ok {
		ev := map[string]any{}
		if e.Host != "" {
			ev["endpoint"] = e.Host
		}
		switch e.Kind {
		case remote.Unauthorized:
			return Cause{CredentialRejected, ev}
		case remote.RateLimited:
			return Cause{DeviceRateLimited, ev}
		case remote.Conflict:
			return Cause{DeviceStateChanged, ev}
		case remote.Retryable, remote.Unknown:
			return Cause{DeviceUnreachable, ev}
		case remote.Terminal:
			return Cause{DeviceRefused, ev}
		}
	}
	return Cause{Code: Failed}
}

func text(ev map[string]any, key string) string {
	switch v := ev[key].(type) {
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	case nil:
		return ""
	}
	return fmt.Sprint(ev[key])
}

var sentences = map[string]func(Cause, bool) string{}

// Each area registers its own sentences. A repeated code is always an error.
func registerSentences(entries map[string]func(Cause, bool) string) {
	for code, render := range entries {
		registerSentence(code, render)
	}
}

func registerFixedSentences(entries map[string]string) {
	for code, message := range entries {
		registerSentence(code, func(Cause, bool) string { return message })
	}
}

func registerSentence(code string, render func(Cause, bool) string) {
	if _, exists := sentences[code]; exists {
		panic(fmt.Sprintf("cause: duplicate sentence for %q", code))
	}
	sentences[code] = render
}

// subject is the system a delivery was for, by the name its consumer has.
func subject(ev map[string]any) string {
	if name := text(ev, "consumerName"); name != "" {
		return name
	}
	if name := text(ev, "dnsProfile"); name != "" {
		return "The DNS provider " + name
	}
	return "The system"
}

func endpointSuffix(ev map[string]any) string {
	if e := text(ev, "endpoint"); e != "" {
		return " (" + e + ")"
	}
	return ""
}

// Sentence is the cause in one sentence for the operator. It names no step of
// the engine and no class of retry. rolledBack says the previous selection was
// put back afterwards.
func Sentence(c Cause, rolledBack bool) string {
	if render := sentences[c.Code]; render != nil {
		return render(c, rolledBack)
	}
	ev := c.Evidence
	at := endpointSuffix(ev)
	var s string
	switch c.Code {
	case ServedOtherCertificate:
		s = "After the change the system still served a different certificate than the one that was delivered" + at
		if rolledBack {
			return s + ", so the previous selection was restored."
		}
		return s + "."
	case EndpointNotAllowed:
		return endpointSentence(ev)
	case EndpointNotObservable:
		s = "After the change the system could not be reached to check which certificate it serves" + at
	case CredentialRejected:
		if text(ev, "dnsProfileId") != "" {
			if name := text(ev, "dnsProfile"); name != "" {
				return "DNS provider " + name + " rejected the credential."
			}
			return "The DNS provider rejected the credential for this profile."
		}
		if text(ev, "caProfileId") != "" {
			if name := text(ev, "caProfile"); name != "" {
				return "Certificate authority " + name + " rejected the credential."
			}
			return "The certificate authority rejected the credential for this profile."
		}
		s = subject(ev) + " rejected the stored credential."
		if name := text(ev, "connectionProfile"); name != "" {
			s = name + " rejected the stored credential."
			if text(ev, "consumerName") != "" {
				s = subject(ev) + " rejected the credential of the connection " + name + "."
			}
		}
		return s + " Nothing calls it until the credential works again."
	case DeviceUnreachable:
		s = subject(ev) + " could not be reached or did not answer as expected" + at
	case DeviceRateLimited:
		s = subject(ev) + " asked to be called less often" + at
	case DeviceRefused:
		s = subject(ev) + " refused the request" + at + ", and repeating it would not help"
	case DeviceStateChanged:
		s = subject(ev) + " holds something that would be overwritten, so nothing was changed" + at
	case DeviceIdentityChanged:
		s = "The address now answers as a different device than the one this connection was made for, so nothing was written"
		if name := text(ev, "connectionProfile"); name != "" {
			s = "The address of the connection " + name + " answers as another device, so nothing was written"
		}
		return s + "."
	case DeviceSharedByProfiles:
		s = "Another connection profile already reaches this device, so nothing was written"
		return s + "."
	case ApprovalMissing:
		if certificate, system := text(ev, "certificateName"), text(ev, "consumerName"); certificate != "" && system != "" {
			what := "delivery"
			if ev["first"] == true {
				what = "first delivery"
			}
			return "Approve the " + what + " of " + certificate + " to " + system + "."
		}
		s = "This is a production action and no approval covers it"
		if a := text(ev, "action"); a != "" {
			s = "The action " + strings.ReplaceAll(a, "_", " ") + " is a production action and no approval covers it"
		}
		return s + "."
	case VersionExpired:
		s = "This certificate version has expired and is not delivered"
		return s + "."
	case RolledBackByAdmin:
		if !rolledBack {
			return "An administrator started a rollback of this delivery. VERNIMP has not confirmed yet that the previous selection is back in place."
		}
		return "An administrator rolled this delivery back; the previous selection is back in place."
	case RollbackNotForDelivery:
		return "This rollback does not belong to the delivery it claims to undo, so nothing was written."
	case RollbackPlacesChanged:
		return "The places this delivery changed are no longer the ones the rollback was approved for; a new approval has to name them."
	case RollbackFailed:
		return "The delivery failed and putting the previous selection back failed too; the system is in a state nobody has proved."
	case Parked:
		return "The work stopped and waits for an operator."
	case AuditChain:
		return "The audit log does not verify against its stored history."
	case IssuanceFailed:
		return "The certificate could not be issued."
	case Expiring:
		return "The newest certificate version is close to expiry."
	case ChainProblem:
		return "The endpoint serves the intended certificate, but its chain could not be verified."
	case NameMismatch:
		return "The endpoint serves the intended certificate, but the certificate does not cover its name."
	default:
		s = "The work failed"
	}
	return finishSentence(s, rolledBack)
}

func finishSentence(s string, rolledBack bool) string {
	if rolledBack {
		return s + ", and the previous selection was restored."
	}
	return s + "."
}

// EvidenceKeys lists the keys of evidence in a stable order.
func EvidenceKeys(ev map[string]any) []string {
	keys := make([]string, 0, len(ev))
	for k := range ev {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
