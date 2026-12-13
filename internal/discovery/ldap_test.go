package discovery

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestLDAPReportsUnsupportedFraming(t *testing.T) {
	for _, response := range []string{
		"\x30\x84\x00\x00\x00\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00",
		"\x30\x0d\x02\x01\x01\x78\x81\x07\x0a\x01\x00\x04\x00\x04\x00",
	} {
		if err := ldapStartTLS(io.Discard, bufio.NewReader(strings.NewReader(response))); !errors.Is(err, errLDAPEncoding) {
			t.Errorf("padded length yielded %v", err)
		}
	}
}
