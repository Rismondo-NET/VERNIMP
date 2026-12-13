package httpapi

import (
	"bytes"
	"encoding/json"
)

// The certificates that can answer for a name of the console (allowed_hosts).
const (
	// NameManaged: a certificate VERNIMP issued and delivered to the console.
	NameManaged = "managed"
	// NameInternalCA: the certificate of the installation's own CA.
	NameInternalCA = "internal_ca"
	// NameConfigured: the certificate of tls_cert and tls_key.
	NameConfigured = "configured"
	// NameNone: no certificate covers the name, so a browser or client that
	// verifies the certificate refuses the connection.
	NameNone = "none"
)

// ConsoleName says which certificate the console presents for one of its names.
type ConsoleName struct {
	Name        string `json:"name"`
	Certificate string `json:"certificate"`
	// Fingerprint and NotAfter belong to the certificate named in Certificate;
	// both are empty for NameNone.
	Fingerprint string  `json:"fingerprint,omitempty"`
	NotAfter    *string `json:"notAfter,omitempty"`
	// Reason says, for NameNone and for a fallback, why: what the internal CA
	// cannot sign, or that a managed certificate has ended.
	Reason string `json:"reason,omitempty"`
}

// consoleNames lists the names of the console and what answers for each.
func (s *Server) consoleNames(c *call) (int, any, error) {
	names := []ConsoleName{}
	if s.ConsoleNames != nil {
		names = s.ConsoleNames(c.r.Context())
	}
	return ok(map[string]any{"names": names})
}

func (s *Server) getConsoleAddress(c *call) (int, any, error) {
	view, err := s.as(c).ConsoleAddress(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(view)
}

type consoleAddressEdit struct {
	revision string
	selected string
	server   bool
}

// Require exactly one revision and one address, with no duplicate keys.
// Only an explicit empty string clears a preference.
func (in *consoleAddressEdit) UnmarshalJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return errBadRequest
	}
	var hasAddress bool
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return errBadRequest
		}
		token, err := d.Token()
		value, ok := token.(string)
		if err != nil || !ok {
			return errBadRequest
		}
		switch key {
		case "revision":
			if in.revision != "" || value == "" {
				return errBadRequest
			}
			in.revision = value
		case "selectedUrl", "serverUrl":
			if hasAddress {
				return errBadRequest
			}
			hasAddress, in.selected, in.server = true, value, key == "serverUrl"
		default:
			return errBadRequest
		}
	}
	if in.revision == "" || !hasAddress {
		return errBadRequest
	}
	return nil
}

func (s *Server) setConsoleAddress(c *call) (int, any, error) {
	var in consoleAddressEdit
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	view, err := s.as(c).SetConsoleAddress(c.r.Context(), in.selected, in.revision, in.server)
	if err != nil {
		return failed(err)
	}
	if in.server && ((view.ServerURL != "" && view.ServerURL != view.PublicURL) || (view.ServerURL == "" && view.DefaultURL != view.PublicURL)) {
		return 202, view, nil
	}
	return ok(view)
}

// uncoveredNames are the names with no certificate at all.
func uncoveredNames(names []ConsoleName) []string {
	out := []string{}
	for _, n := range names {
		if n.Certificate == NameNone {
			out = append(out, n.Name)
		}
	}
	return out
}
