package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/mailframe"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
)

type smtpKind struct{}

func (smtpKind) replaysUnknown() {}

func (smtpKind) reboundSecret(old, next profile) string {
	for _, name := range []string{"host", "username", "roots_pem"} {
		if setting[string](old, name) != setting[string](next, name) {
			return "password"
		}
	}
	if setting[int](old, "port") != setting[int](next, "port") {
		return "password"
	}
	return ""
}

func (smtpKind) Definition() Definition {
	return Definition{ID: "smtp", Name: "SMTP mail", Fields: []Field{
		{ID: "host", Label: "Server", Type: "string", Required: true},
		{ID: "port", Label: "Port", Type: "integer", Required: true},
		{ID: "tls_mode", Label: "TLS mode", Type: "select", Required: true, Choices: []string{"starttls", "implicit"}},
		{ID: "username", Label: "User name", Type: "string"},
		{ID: "password", Label: "Password", Type: "string", Secret: true},
		{ID: "from", Label: "From", Type: "string", Required: true},
		{ID: "to", Label: "Recipients", Type: "strings", Required: true},
		{ID: "roots_pem", Label: "Trusted CA certificates (PEM)", Type: "pem"},
	}}
}

// net/smtp inserts the envelope mailbox into angle brackets without quoting
// the local part. Only plain ASCII dot-atom mailboxes are supported.
var smtpLocal = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")

func address(s string) (*mail.Address, error) {
	if len(s) > 512 || strings.ContainsAny(s, "\r\n\x00") {
		return nil, ErrInvalid
	}
	a, err := mail.ParseAddress(s)
	if err != nil {
		return nil, ErrInvalid
	}
	local, domain, ok := strings.Cut(a.Address, "@")
	if !ok || len(local) > 64 || len(a.Address) > 254 || !smtpLocal.MatchString(local) || !validHost(domain) {
		return nil, ErrInvalid
	}
	return a, nil
}

func (smtpKind) validate(p profile) error {
	if !validHost(setting[string](p, "host")) {
		return invalid("host", "must be a DNS name or IP address")
	}
	if port := setting[int](p, "port"); port < 1 || port > 65535 {
		return invalid("port", "must be between 1 and 65535")
	}
	if mode := setting[string](p, "tls_mode"); mode != "implicit" && mode != "starttls" {
		return invalid("tls_mode", "must be starttls or implicit")
	}
	if u := setting[string](p, "username"); len(u) > 512 || strings.ContainsAny(u, "\r\n\x00") || (u == "") != (p.secret("password") == "") || strings.ContainsRune(p.secret("password"), '\x00') {
		return invalid("SMTP authentication", "needs both a valid user name and password, or neither")
	}
	if _, err := address(setting[string](p, "from")); err != nil {
		return invalid("from", "must be one email address without line breaks")
	}
	to := setting[[]string](p, "to")
	if len(to) < 1 || len(to) > 50 {
		return invalid("to", "must contain 1 to 50 email addresses")
	}
	for _, a := range to {
		if _, err := address(a); err != nil {
			return invalid("to", "must contain email addresses without line breaks")
		}
	}
	_, err := rootPool(setting[string](p, "roots_pem"))
	return err
}

// mailBytes writes every mail in the same way: the text, the same in the look
// of the console, and the files if there are any.
func mailBytes(m Message, from *mail.Address, to []*mail.Address, now time.Time) ([]byte, error) {
	if m.mail == nil {
		html, err := m.html()
		if err != nil {
			return nil, err
		}
		m.mail = &customer.Copy{Mail: customer.Mail{Subject: m.Subject, Text: m.plainText(), HTML: html}}
	}
	return copyBytes(m, from, to, now)
}

func mailHead(b *bytes.Buffer, id string, from *mail.Address, to []*mail.Address, now time.Time) {
	fmt.Fprintf(b, "Date: %s\r\nMessage-ID: <%s@vernimp.invalid>\r\nFrom: %s\r\nTo: ", now.UTC().Format(time.RFC1123Z), id, from)
	for i, a := range to {
		if i > 0 {
			b.WriteString(",\r\n ")
		}
		b.WriteString(a.String())
	}
}

// copyBytes writes the text, the HTML with its picture, and the files. Replies
// to a report go to the provider's contact address, not to the channel's sender.
func copyBytes(m Message, from *mail.Address, to []*mail.Address, now time.Time) ([]byte, error) {
	if strings.ContainsAny(m.mail.Subject, "\r\n\x00") || !label.MatchString(m.ID) {
		return nil, ErrInvalid
	}
	var b bytes.Buffer
	mailHead(&b, m.ID, from, to, now)
	if m.mail.ReplyTo != "" {
		reply, err := address(m.mail.ReplyTo)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "\r\nReply-To: %s", reply)
	}
	fmt.Fprintf(&b, "\r\nSubject: %s\r\nMIME-Version: 1.0\r\n", mime.BEncoding.Encode("UTF-8", m.mail.Subject))
	kind, body, err := mailBody(m.mail.Mail, "logo."+m.ID+"@vernimp.invalid")
	if err != nil {
		return nil, err
	}
	if len(m.mail.Files) == 0 {
		fmt.Fprintf(&b, "Content-Type: %s\r\n\r\n", kind)
		_, err := b.Write(body)
		return b.Bytes(), err
	}
	parts := multipart.NewWriter(&b)
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", parts.Boundary())
	text, err := parts.CreatePart(textproto.MIMEHeader{"Content-Type": {kind}})
	if err != nil {
		return nil, err
	}
	if _, err := text.Write(body); err != nil {
		return nil, err
	}
	for _, f := range m.mail.Files {
		kind := map[string]string{customer.PDF: "application/pdf", customer.CSV: "text/csv; charset=utf-8"}[f.Kind]
		if kind == "" {
			continue
		}
		part, err := parts.CreatePart(textproto.MIMEHeader{"Content-Type": {kind}, "Content-Transfer-Encoding": {"base64"},
			"Content-Disposition": {mime.FormatMediaType("attachment", map[string]string{"filename": f.Name})}})
		if err != nil {
			return nil, err
		}
		if err := writeBase64(part, f.Data); err != nil {
			return nil, err
		}
	}
	err = parts.Close()
	return b.Bytes(), err
}

// mailBody is the text and the same as HTML: a mail program shows the last form
// it knows. The picture belongs to them and is not an attachment. Its Content-ID
// is that of this mail alone, because a mail program can keep pictures by it.
func mailBody(m customer.Mail, contentID string) (kind string, body []byte, err error) {
	html, picture := mailframe.Parts(m.HTML, contentID)
	var both bytes.Buffer
	forms := multipart.NewWriter(&both)
	for _, form := range [][2]string{{"text/plain", m.Text}, {"text/html", html}} {
		part, err := forms.CreatePart(textproto.MIMEHeader{"Content-Type": {form[0] + "; charset=UTF-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		if err != nil {
			return "", nil, err
		}
		w := quotedprintable.NewWriter(part)
		if _, err := w.Write([]byte(form[1])); err != nil {
			return "", nil, err
		}
		if err := w.Close(); err != nil {
			return "", nil, err
		}
	}
	if err := forms.Close(); err != nil {
		return "", nil, err
	}
	kind = fmt.Sprintf("multipart/alternative; boundary=%q", forms.Boundary())
	if picture == nil {
		return kind, both.Bytes(), nil
	}
	var b bytes.Buffer
	parts := multipart.NewWriter(&b)
	text, err := parts.CreatePart(textproto.MIMEHeader{"Content-Type": {kind}})
	if err != nil {
		return "", nil, err
	}
	if _, err := text.Write(both.Bytes()); err != nil {
		return "", nil, err
	}
	image, err := parts.CreatePart(textproto.MIMEHeader{"Content-Type": {"image/png"}, "Content-Transfer-Encoding": {"base64"},
		"Content-ID": {"<" + contentID + ">"}, "Content-Disposition": {`inline; filename="logo.png"`}})
	if err != nil {
		return "", nil, err
	}
	if err := errors.Join(writeBase64(image, picture), parts.Close()); err != nil {
		return "", nil, err
	}
	return fmt.Sprintf("multipart/related; type=\"multipart/alternative\"; boundary=%q", parts.Boundary()), b.Bytes(), nil
}

func writeBase64(w io.Writer, raw []byte) error {
	for data := base64.StdEncoding.EncodeToString(raw); data != ""; {
		n := min(76, len(data))
		if _, err := io.WriteString(w, data[:n]+"\r\n"); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (smtpKind) send(ctx context.Context, t transport, p profile, m Message) Result {
	var r Result
	host := setting[string](p, "host")
	from, err := address(setting[string](p, "from"))
	if err != nil {
		return r.failed(Parked, "message", "notification_message_invalid", "The email has invalid headers and was not sent.")
	}
	var to []*mail.Address
	for _, s := range setting[[]string](p, "to") {
		a, err := address(s)
		if err != nil {
			return r.failed(Parked, "message", "notification_message_invalid", "The email has invalid headers and was not sent.")
		}
		to = append(to, a)
	}
	body, err := mailBytes(m, from, to, t.clk.Now())
	if err != nil {
		return r.failed(Parked, "message", "notification_message_invalid", "The email has invalid headers and was not sent.")
	}
	d, err := t.destination(ctx, host)
	if err != nil {
		return resolutionFailure(r, err)
	}
	r.step("resolved", "ok")
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(setting[int](p, "port"))))
	if err != nil {
		return r.failed(Retrying, "connected", "notification_connect_failed", "The mail server could not be reached.")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	r.step("connected", "ok")
	wire := conn
	implicit := setting[string](p, "tls_mode") == "implicit"
	tlsConfig := t.tls(host, setting[string](p, "roots_pem"))
	if implicit {
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return tlsFailure(r)
		}
		r.step("tls", "ok")
		wire = tlsConn
	}
	c, err := smtp.NewClient(wire, host)
	if err != nil {
		return smtpRefusal(r, "greeting", err)
	}
	defer c.Close()
	if !implicit {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return r.failed(Parked, "tls", "notification_starttls_required", "The mail server did not offer STARTTLS; no message or credential was sent.")
		}
		if err := c.StartTLS(tlsConfig); err != nil {
			return tlsFailure(r)
		}
		if state, ok := c.TLSConnectionState(); !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
			return tlsFailure(r)
		}
		r.step("tls", "ok")
	}
	if user := setting[string](p, "username"); user != "" {
		if err := c.Auth(smtp.PlainAuth("", user, p.secret("password"), host)); err != nil {
			var reply *textproto.Error
			if errors.As(err, &reply) && reply.Code/100 == 4 {
				return smtpRefusal(r, "authenticated", err)
			}
			return r.failed(Parked, "authenticated", "notification_auth_failed", "The mail server rejected authentication or did not support it.")
		}
		r.step("authenticated", "ok")
	} else {
		r.step("authenticated", "not_required")
	}
	if err := c.Mail(from.Address); err != nil {
		return smtpRefusal(r, "envelope", err)
	}
	for _, a := range to {
		if err := c.Rcpt(a.Address); err != nil {
			if r = smtpRefusal(r, "envelope", err); r.State == Parked {
				r.Refused, r.Cause.Summary = a.Address, "The mail server refused the address "+a.Address+". Nobody received this email."
			}
			return r
		}
	}
	data, err := c.Data()
	if err != nil {
		return smtpRefusal(r, "accepted", err)
	}
	if _, err := data.Write(body); err != nil {
		return smtpRefusal(r, "accepted", err)
	}
	if err := data.Close(); err != nil {
		var reply *textproto.Error
		if errors.As(err, &reply) && (reply.Code/100 == 4 || reply.Code/100 == 5) {
			return smtpRefusal(r, "accepted", err)
		}
		return r.failed(Unknown, "accepted", "notification_outcome_unknown", "The email was submitted, but the mail server did not confirm whether it accepted it.")
	}
	return r.accepted()
}

func smtpRefusal(r Result, step string, err error) Result {
	var reply *textproto.Error
	if errors.As(err, &reply) && reply.Code/100 == 5 {
		return r.failed(Parked, step, "notification_rejected", "The mail server permanently rejected this request.")
	}
	return r.failed(Retrying, step, "notification_smtp_failed", "The mail server did not complete this step.")
}

func tlsFailure(r Result) Result {
	return r.failed(Retrying, "tls", "notification_tls_failed", "A verified TLS connection to the channel could not be established.")
}

func resolutionFailure(r Result, err error) Result {
	if errors.Is(err, netguard.ErrTenantNetwork) {
		return r.failed(Parked, "resolved", "notification_address_refused", "The server of this channel is in a network that is not assigned to this tenant. Enter another server, or ask the platform administrator to assign the network for notifications.")
	}
	if errors.Is(err, netguard.ErrRefused) {
		return r.failed(Parked, "resolved", "notification_address_blocked", "The server of this channel has an address that VERNIMP never connects to, such as its own or a link-local address. Enter another server.")
	}
	return r.failed(Retrying, "resolved", "notification_resolution_failed", "The channel server name could not be resolved.")
}
