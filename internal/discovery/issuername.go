package discovery

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	namePart    = regexp.MustCompile(`(?i)^\s*([a-z][a-z\d-]*|(?:oid\.)?\d+(?:\.\d+)+)\s*=(?:\s*"((?:[^"\\]|""|\\.)*)"\s*|((?:[^"\\,+;]|\\[ "#+,;<=>\\])*))([,+;]|$)`)
	nameEscaped = regexp.MustCompile(`\\(.)`)
)

// issuerName is the short name the console shows for an issuer: "Let's Encrypt
// YR1" for "CN=YR1,O=Let's Encrypt,C=US". Any text that cannot be read for
// certain stays as it is. It follows issuerName in web/static/ui.js, so that a
// list sorts by what it shows.
func issuerName(text string) string {
	var cn, o []string
	for rest := text; ; {
		m := namePart.FindStringSubmatchIndex(rest)
		if m == nil {
			return text
		}
		var value string
		if m[4] >= 0 {
			value = strings.ReplaceAll(rest[m[4]:m[5]], `""`, `"`)
		} else {
			value = strings.TrimSpace(rest[m[6]:m[7]])
		}
		value = nameEscaped.ReplaceAllString(value, "$1")
		switch strings.ToLower(rest[m[2]:m[3]]) {
		case "cn":
			cn = append(cn, value)
		case "o":
			o = append(o, value)
		}
		if m[8] == m[9] {
			break
		}
		rest = rest[m[1]:]
	}
	if len(cn)+len(o) == 0 || len(cn) > 1 || len(o) > 1 {
		return text
	}
	for _, value := range append(cn, o...) {
		if value == "" || strings.HasPrefix(value, "#") {
			return text
		}
	}
	switch {
	case len(cn) == 0:
		return o[0]
	case len(o) == 0:
		return cn[0]
	}
	owner := o[0]
	if i := strings.IndexFunc(owner, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }); i >= 0 {
		owner = owner[:i]
	}
	if strings.Contains(strings.ToLower(cn[0]), strings.ToLower(owner)) {
		return cn[0]
	}
	return o[0] + " " + cn[0]
}
