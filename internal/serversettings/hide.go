package serversettings

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// hiddenPart follows an address of which not everything is shown. A user name,
// a query or a fragment can be a credential, and the page, the audit log and
// the record beside the database have many readers.
const hiddenPart = " (user name, query or fragment hidden)"

var (
	startsWithAddress = regexp.MustCompile(`^\s*[A-Za-z][A-Za-z0-9+.-]*://`)

	jsonString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	// An address in quotation marks ends with them. Any other one ends at a
	// space, but a query can contain spaces, so it takes the rest of the text.
	addressInText = regexp.MustCompile(`(?s)"[A-Za-z][A-Za-z0-9+.-]*://(?:[^"\\]|\\.)*"|[A-Za-z][A-Za-z0-9+.-]*://(?:[^?#]*@)?[^\s?#]*(?:[?#].*)?`)
)

// Hidden is v as it may leave the server: every address in it, in a value, a
// name or a sentence, without the parts that can be a credential. The page, the
// review, refusals, the audit log, alerts, the record beside the database and
// the commands on the server all show what this function returns.
func Hidden[T any](v T) T {
	var none T
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(v) != nil {
		return none // not readable, so nobody can say what it contains
	}
	shown := jsonString.ReplaceAllFunc(b.Bytes(), func(literal []byte) []byte {
		var s string
		if json.Unmarshal(literal, &s) != nil {
			return []byte(`""`)
		}
		if out := hideInText(s); out != s {
			return mustJSON(out)
		}
		return literal
	})
	if bytes.Equal(shown, b.Bytes()) {
		return v // nothing to hide: the form of the value stays
	}
	var out T
	if json.Unmarshal(shown, &out) != nil {
		return none
	}
	return out
}

func hideInText(text string) string {
	// A setting that is an address ends with the text, so a space in its path
	// does not end it. The query or fragment takes the rest.
	if startsWithAddress.MatchString(text) && strings.ContainsAny(text, "?#") {
		text = hideAddress(text)
	}
	return addressInText.ReplaceAllStringFunc(text, func(address string) string {
		if inner, quoted := strings.CutPrefix(address, `"`); quoted {
			return `"` + hideAddress(strings.TrimSuffix(inner, `"`)) + `"`
		}
		trimmed := strings.TrimRight(address, ".,;:)")
		return hideAddress(trimmed) + address[len(trimmed):]
	})
}

func hideAddress(address string) string {
	if strings.HasSuffix(address, hiddenPart) {
		return address
	}
	u, err := url.Parse(address)
	// A user name after a space or a second scheme belongs to another address.
	if before := address[:max(strings.LastIndex(address, "@"), 0)]; strings.ContainsAny(before, " \t\r\n") || strings.Count(before, "://") > 1 {
		err = errors.New("two addresses")
	}
	if err != nil {
		return "(address hidden, because it cannot be read)"
	}
	if u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.Contains(address, "#") {
		return address
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String() + hiddenPart
}

// refuseCredentials refuses an address of which a part would be hidden. The
// message does not repeat it.
func refuseCredentials(key string, value json.RawMessage) error {
	if !bytes.Equal(Hidden(value), value) || bytes.Contains(value, []byte(hiddenPart)) {
		return Refuse(key, "Enter the address without a user name, password, query or fragment. An address that is shown with a hidden part has to be entered again.")
	}
	return nil
}
