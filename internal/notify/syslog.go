package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type syslogKind struct{}

func (syslogKind) auditTransport(p profile) (string, string, bool) {
	transport := setting[string](p, "transport")
	if transport == "" {
		transport = "tls"
	}
	format := setting[string](p, "format")
	if format == "" {
		format = "rfc5424"
	}
	return transport, format, transport == "tcp" && setting[bool](p, "plaintext_ack")
}

func (syslogKind) Definition() Definition {
	return Definition{ID: "syslog", Name: "Syslog", Fields: []Field{
		{ID: "host", Label: "Collector host", Type: "string", Required: true},
		{ID: "port", Label: "Collector port", Type: "integer", Required: true, Hint: "The standard TLS port is 6514."},
		{ID: "transport", Label: "Transport", Type: "select", Choices: []string{"tls", "tcp"}},
		{ID: "plaintext_ack", Label: "I understand plain TCP is not encrypted", Type: "boolean", ShowWhen: map[string]string{"transport": "tcp"}},
		{ID: "format", Label: "Message format", Type: "select", Choices: []string{"rfc5424", "cef"}},
		{ID: "enterprise_id", Label: "Private Enterprise Number", Type: "integer",
			Hint: "Optional IANA-assigned number for custom RFC 5424 structured data fields."},
		trustedRoots,
		{ID: "client_cert_pem", Label: "Client certificate chain (PEM)", Type: "pem", Secret: true},
		{ID: "client_key_pem", Label: "Client private key (PEM)", Type: "pem", Secret: true},
	}}
}

func (syslogKind) reboundSecret(old, next profile) string {
	if next.secrets["client_key_pem"].IsZero() {
		return ""
	}
	for _, f := range []string{"host", "transport", "roots_pem"} {
		if setting[string](old, f) != setting[string](next, f) {
			return "client_key_pem"
		}
	}
	if setting[int](old, "port") != setting[int](next, "port") {
		return "client_key_pem"
	}
	return ""
}

func (syslogKind) validate(p profile) error {
	if !validHost(setting[string](p, "host")) {
		return invalid("host", "must be a hostname or an IP address")
	}
	if port := setting[int](p, "port"); port < 1 || port > 65535 {
		return invalid("port", "must be between 1 and 65535")
	}
	if format := setting[string](p, "format"); format != "" && format != "rfc5424" && format != "cef" {
		return invalid("format", "must be rfc5424 or cef")
	}
	if pen := setting[int](p, "enterprise_id"); pen < 0 || uint64(pen) > 4294967294 || pen == 32473 {
		return invalid("enterprise_id", "must be an assigned Private Enterprise Number")
	}
	roots := setting[string](p, "roots_pem")
	cert, key := p.secrets["client_cert_pem"].Reveal(), p.secrets["client_key_pem"].Reveal()
	switch setting[string](p, "transport") {
	case "", "tls":
		if _, err := rootPool(roots); err != nil {
			return err
		}
		if len(cert) > 0 || len(key) > 0 {
			if _, err := tls.X509KeyPair(cert, key); err != nil {
				return invalid("client credentials", "must contain a matching PEM certificate and private key")
			}
		}
	case "tcp":
		if !setting[bool](p, "plaintext_ack") {
			return invalid("plaintext_ack", "must acknowledge that plain TCP is not encrypted")
		}
		if roots != "" || len(cert) > 0 || len(key) > 0 {
			return invalid("TLS settings", "require TLS transport")
		}
	default:
		return invalid("transport", "must be tls or tcp")
	}
	return nil
}

func (syslogKind) send(ctx context.Context, t transport, p profile, m Message) Result {
	var r Result
	host, port := setting[string](p, "host"), setting[int](p, "port")
	d, err := t.destination(ctx, host, p)
	if err != nil {
		return resolutionFailure(r, err)
	}
	r.step("resolved", "ok")
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return r.failed(Retrying, "connected", "notification_connect_failed", "The syslog collector could not be reached.")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	r.step("connected", "ok")
	wire := conn
	auth := "not_required"
	if setting[string](p, "transport") != "tcp" {
		cfg := t.tls(host, setting[string](p, "roots_pem"))
		if cert := p.secrets["client_cert_pem"].Reveal(); len(cert) > 0 {
			pair, err := tls.X509KeyPair(cert, p.secrets["client_key_pem"].Reveal())
			if err != nil {
				return r.failed(Parked, "tls", "notification_configuration_failed", "The syslog client credentials are invalid.")
			}
			cfg.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if err := info.SupportsCertificate(&pair); err != nil {
					return &tls.Certificate{}, nil
				}
				auth = "supplied"
				return &pair, nil
			}
		}
		secure := tls.Client(conn, cfg)
		if err := secure.HandshakeContext(ctx); err != nil {
			return tlsFailure(r)
		}
		wire = secure
		r.step("tls", "ok")
	} else {
		r.step("tls", "not_encrypted")
	}
	r.step("authenticated", auth)
	message, err := syslogMessage(m, setting[string](p, "format"), setting[int](p, "enterprise_id"))
	if err != nil {
		return r.failed(Parked, "written", "notification_message_invalid", "The syslog message could not be encoded.")
	}
	frame := strconv.Itoa(len(message)) + " " + message
	if n, err := wire.Write([]byte(frame)); err != nil || n != len(frame) {
		return r.failed(Unknown, "written", "notification_outcome_unknown", "The complete syslog frame could not be confirmed as written.")
	}
	// RFC 5425 has no application acknowledgement. The socket accepted
	// the bytes. The collector has not confirmed receipt or persistence.
	r.State = Sent
	r.step("written", "ok")
	return r
}

var (
	sdEscape  = strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "]", "\\]")
	cefHeader = strings.NewReplacer("\\", "\\\\", "|", "\\|", "\r", " ", "\n", " ")
	cefValue  = strings.NewReplacer("\\", "\\\\", "=", "\\=", "\r", "\\r", "\n", "\\n")
)

func syslogMessage(m Message, format string, pen int) (string, error) {
	event := display(m.Event, 32)
	sys, cef := 6, 1
	switch notificationSeverity(m) {
	case "warning":
		sys, cef = 4, 5
	case "error":
		sys, cef = 3, 8
	case "critical":
		sys, cef = 2, 10
	}
	// local0 facility. RFC 5424 allows at most six fractional digits.
	stamp := m.OccurredAt.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.999999Z")
	header := fmt.Sprintf("<%d>1 %s - VERNIMP - %s ", 16*8+sys, stamp, event)
	object := ""
	if m.Object != nil {
		object = m.Object.Name
	}
	if format == "cef" {
		detail := notificationDetails(m)
		return fmt.Sprintf("%s- CEF:0|VERNIMP|VERNIMP|1|%s|%s|%d|msg=%s cs1Label=Object cs1=%s cs2Label=Console cs2=%s externalId=%s",
			header, cefHeader.Replace(event), cefHeader.Replace(m.Subject), cef, cefValue.Replace(clipUTF8(detail, 2800)),
			cefValue.Replace(object), cefValue.Replace(m.URL), cefValue.Replace(m.ID)), nil
	}
	sd := "[meta language=\"en\"]"
	if pen != 0 {
		sd += fmt.Sprintf("[vernimp@%d id=\"%s\" severity=\"%s\" object=\"%s\" console=\"%s\"]",
			pen, sdEscape.Replace(m.ID), notificationSeverity(m), sdEscape.Replace(object), sdEscape.Replace(m.URL))
	}
	// Keep well below the optional 8192-octet receive size of RFC 5425.
	// Use a compact notification summary for large digests.
	message := struct {
		ID       string `json:"id"`
		Event    string `json:"event"`
		Severity string `json:"severity"`
		Subject  string `json:"subject"`
		Object   string `json:"object"`
		Detail   string `json:"detail"`
		URL      string `json:"url"`
	}{m.ID, m.Event, notificationSeverity(m), m.Subject, object, clipUTF8(notificationDetails(m), 1200), m.URL}
	body, err := json.Marshal(message)
	return header + sd + " \ufeff" + string(body), err
}
