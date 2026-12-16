package tlsprobe

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// No peer text enters diagnostics. The greeting, capability list and upgrade
// must each finish before the next client command on the same connection.
func smtpStartTLS(conn io.ReadWriter) error {
	r := bufio.NewReaderSize(conn, 512)
	if !smtpReply(r, "220", false) {
		return errors.New("SMTP greeting failed")
	}
	if _, err := io.WriteString(conn, "EHLO vernimp.invalid\r\n"); err != nil || !smtpReply(r, "250", true) {
		return errors.New("SMTP EHLO failed or STARTTLS was not offered")
	}
	if _, err := io.WriteString(conn, "STARTTLS\r\n"); err != nil || !smtpReply(r, "220", false) {
		return errors.New("SMTP STARTTLS refused or invalid reply")
	}
	return nil
}

// Bound each reply to 32 lines of at most 512 octets including CRLF.
// In EHLO, the first line identifies the server. Only subsequent lines
// can advertise an extension, and STARTTLS takes no arguments.
func smtpReply(r *bufio.Reader, code string, ehlo bool) bool {
	offered := false
	for i := range 32 {
		raw, err := r.ReadSlice('\n')
		if err != nil || len(raw) > 512 {
			return false
		}
		line, ok := strings.CutSuffix(string(raw), "\r\n")
		if !ok || !strings.HasPrefix(line, code) {
			return false
		}
		rest := line[len(code):]
		more := strings.HasPrefix(rest, "-")
		if rest != "" && !more && rest[0] != ' ' {
			return false
		}
		if rest != "" {
			rest = rest[1:]
		}
		for _, c := range rest {
			if (c < ' ' && c != '\t') || c > '~' {
				return false
			}
		}
		if ehlo {
			if rest == "" || rest[0] == ' ' || strings.ContainsRune(rest, '\t') {
				return false
			}
			if i > 0 {
				keyword, _, args := strings.Cut(rest, " ")
				for j, c := range keyword {
					if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || j > 0 && c == '-') {
						return false
					}
				}
				if strings.EqualFold(keyword, "STARTTLS") {
					if offered || args {
						return false
					}
					offered = true
				}
			}
		}
		if !more {
			return r.Buffered() == 0 && (!ehlo || offered)
		}
	}
	return false
}
