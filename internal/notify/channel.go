// Package notify delivers journalled lifecycle notifications through registered channels.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var ErrInvalid = errors.New("invalid notification settings")

func invalid(field, problem string) error { return fmt.Errorf("%w: %s %s", ErrInvalid, field, problem) }

// Field describes how to render and validate a channel setting in a client.
type Field struct {
	ID       string            `json:"id"`
	Label    string            `json:"label"`
	Type     string            `json:"type"`
	Required bool              `json:"required"`
	Secret   bool              `json:"secret"`
	Choices  []string          `json:"choices,omitempty"`
	Hint     string            `json:"hint,omitempty"`
	ShowWhen map[string]string `json:"show_when,omitempty"`
}

type Definition struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
}

const privateAddresses = "private_addresses"

func channelDefinition(k Kind) Definition {
	d := k.Definition()
	for i, f := range d.Fields {
		if f.ID == "host" || f.ID == "url" {
			d.Fields = slices.Insert(d.Fields, i+1, Field{
				ID: privateAddresses, Label: "Allowed private addresses", Type: "strings",
				Hint: "Leave blank for a public destination. For a private destination, enter one IP address or range per line, such as 10.1.2.3 or 10.1.2.0/24.",
			})
			break
		}
	}
	return d
}

type ChannelInput struct {
	Name     string
	Kind     string
	Settings map[string]json.RawMessage
	Secrets  map[string]vault.Secret
}

// Channel is safe to return to every signed-in role. It cannot carry secret values.
type Channel struct {
	ID                       string                     `json:"id"`
	Name                     string                     `json:"name"`
	Kind                     string                     `json:"kind"`
	Settings                 map[string]json.RawMessage `json:"settings"`
	SecretSet                map[string]bool            `json:"secret_set"`
	PrivateAddressesPending  bool                       `json:"private_addresses_pending,omitempty"`
	PrivateAddressesUnusable bool                       `json:"private_addresses_unusable,omitempty"`
}

type profile struct {
	Channel
	secrets map[string]vault.Secret
}

func (p profile) secret(name string) string { return string(p.secrets[name].Reveal()) }

// Kind owns its own settings, secret requirements, and wire protocol.
type Kind interface {
	Definition() Definition
	validate(profile) error
	send(context.Context, transport, profile, Message) Result
}

type transport struct {
	guard *netguard.Guard
	clk   clock.Clock
	// tenant limits private destinations to the notification ranges of the
	// cell's tenant. nil is the combined cell.
	tenant *netguard.TenantScope
}

func (t transport) tls(host, roots string) *tls.Config {
	pool, _ := rootPool(roots) // the profile was validated before use
	return &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12, Time: t.clk.Now}
}

func rootPool(text string) (*x509.CertPool, error) {
	if text == "" {
		return nil, nil
	}
	bad := invalid("roots_pem", "must contain only PEM certificate blocks")
	data := bytes.TrimSpace([]byte(text))
	if len(data) == 0 {
		return nil, bad
	}
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	pool := x509.NewCertPool()
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte(begin)) {
			return nil, bad
		}
		closing := bytes.Index(data, []byte(end))
		if closing < 0 {
			return nil, bad
		}
		closing += len(end)
		part := data[:closing]
		if bytes.Contains(part[len(begin):], []byte("-----BEGIN")) {
			return nil, bad
		}
		blk, rest := pem.Decode(part)
		if blk == nil || blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 || len(rest) != 0 {
			return nil, bad
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, bad
		}
		pool.AddCert(cert)
		data = bytes.TrimSpace(data[closing:])
	}
	return pool, nil
}

func setting[T any](p profile, name string) T {
	var v T
	_ = json.Unmarshal(p.Settings[name], &v) // manifest validation precedes use
	return v
}

var label = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validHost(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == ""
	}
	if len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if !hostPattern.MatchString(part) {
			return false
		}
	}
	return true
}

func httpsURL(raw string) (*url.URL, error) {
	if len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\t\\") {
		return nil, ErrInvalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !validHost(u.Hostname()) {
		return nil, ErrInvalid
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, ErrInvalid
		}
	}
	return u, nil
}

// PublicURL validates the optional console base URL. It never takes userinfo,
// queries, or fragments, which could otherwise put credentials in messages.
func PublicURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, err := httpsURL(raw)
	if err != nil || u.RawQuery != "" || u.ForceQuery || (u.Path != "" && u.Path != "/") {
		return "", invalid("public_url", "must be an HTTPS origin")
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

func validateProfile(p profile, k Kind) error {
	if !label.MatchString(p.Name) {
		return invalid("name", "must be a short object name")
	}
	fields := map[string]Field{}
	definition := channelDefinition(k)
	for _, f := range definition.Fields {
		fields[f.ID] = f
	}
	for id := range p.Settings {
		if f, ok := fields[id]; !ok || f.Secret {
			return invalid("settings", "contains an unsupported field")
		}
	}
	for id := range p.secrets {
		if f, ok := fields[id]; !ok || !f.Secret {
			return invalid("secrets", "contains an unsupported field")
		}
	}
	for _, f := range definition.Fields {
		if f.Secret {
			n := len(p.secrets[f.ID].Reveal())
			if n > 4096 || (n == 0 && f.Required) {
				return invalid(f.ID, "is missing or too long")
			}
			continue
		}
		raw, ok := p.Settings[f.ID]
		if !ok {
			if f.Required {
				return invalid(f.ID, "is required")
			}
			continue
		}
		if string(raw) == "null" {
			return invalid(f.ID, "has an invalid type")
		}
		var err error
		switch f.Type {
		case "integer":
			var v int
			err = json.Unmarshal(raw, &v)
		case "boolean":
			var v bool
			err = json.Unmarshal(raw, &v)
		case "strings":
			var v []string
			err = json.Unmarshal(raw, &v)
		default:
			var v string
			err = json.Unmarshal(raw, &v)
			if err == nil && len(v) > 64<<10 {
				err = ErrInvalid
			}
		}
		if err != nil {
			return invalid(f.ID, "has an invalid value")
		}
	}
	if _, err := netguard.ParsePrivateAddresses(setting[[]string](p, privateAddresses)); err != nil {
		return invalid(privateAddresses, err.Error())
	}
	return k.validate(p)
}

func (t transport) destination(ctx context.Context, host string, p profile) (*netguard.Dialer, error) {
	private, err := netguard.ParsePrivateAddresses(setting[[]string](p, privateAddresses))
	if err != nil {
		return nil, netguard.ErrRefused
	}
	policy := netguard.DestinationPolicy(host, private)
	policy.Tenant, policy.Purpose = t.tenant, netguard.PurposeNotification
	d := t.guard.Dialer(policy)
	return d, d.Pin(ctx, host)
}

const (
	Pending   = "pending"
	Sending   = "sending"
	Retrying  = "retrying"
	Unknown   = "unknown"
	Sent      = "sent"
	Parked    = "parked"
	Cancelled = "cancelled"
)

// Result is intentionally made only of local protocol facts, never a remote
// error string, response body or header, URL, or authentication material.
type Result struct {
	State   string        `json:"state"`
	Steps   []Step        `json:"steps"`
	Cause   *MessageCause `json:"cause,omitempty"`
	Refused string        `json:"refused,omitempty"` // The recipient that a mail server refused.
	retryAt time.Time
}

type Step struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

func (r *Result) step(name, state string) { r.Steps = append(r.Steps, Step{name, state}) }
func (r Result) failed(state, step, code, sentence string) Result {
	r.State = state
	stepState := "failed"
	if state == Unknown {
		stepState = Unknown
	}
	r.step(step, stepState)
	r.Cause = &MessageCause{Code: code, Severity: "error", Summary: sentence}
	return r
}

func (r Result) accepted() Result { r.State = Sent; r.step("accepted", "ok"); return r }

func display(s string, maxRunes int) string {
	var b strings.Builder
	for i, r := range []rune(s) {
		if i == maxRunes {
			break
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			r = ' '
		}
		b.WriteRune(r)
	}
	return b.String()
}

const sendTimeout = 15 * time.Second
