package mysqlwire

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"path"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// The agent journal records the code and explanation of a failed load.
const (
	CodeSignIn    = 10 // the socket sign-in was refused
	CodeVersion   = 11 // the release has no statement that reloads TLS
	CodeNoTLS     = 12 // TLS is off or not offered on the socket
	CodeFiles     = 13 // the server uses other files than this delivery
	CodeReach     = 14 // no socket of this unit answered
	CodeShared    = 15 // a delivered file has a second use in the server
	CodeReload    = 20 // the server refused to load the files
	CodePresented = 21 // after loading, the server presents another certificate
	CodeAnswer    = 22 // no clear answer from the server
)

// The accounts the agent can sign in with. An administrator chooses one when
// they allow the unit; the agent never tries another one.
const (
	// Dedicated is an account only for the agent, see SignInHelp.
	Dedicated = "vernimp"
	// Root is the account of the server packages that signs in through the
	// socket. It has every right in the server.
	Root = "root"
)

// Accounts returns the names that a permission can hold.
func Accounts() []string { return []string{Dedicated, Root} }

// Refusal is a reason not to go on, with the exit code and a text of our own.
// It holds no text of the server.
type Refusal struct {
	Code int
	Text string
}

func (r *Refusal) Error() string { return r.Text }

func refuse(code int, format string, args ...any) error {
	return &Refusal{Code: code, Text: fmt.Sprintf(format, args...)}
}

// CodeOf returns the exit code for an error of this package.
func CodeOf(err error) int {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return CodeAnswer
}

// unclear describes an answer that is neither yes nor no.
func unclear(doing string, err error) error {
	var s *ServerError
	if errors.As(err, &s) {
		return refuse(CodeAnswer, "The server answered with error %d %s. Its error log has the reason.", s.Code, doing)
	}
	return refuse(CodeAnswer, "The server gave no clear answer %s.", doing)
}

// SignInHelp says what is missing where the server refuses the account. It
// contains no password and changes no account that exists.
//
// MySQL accepts the operating system user of the account's name as well as the
// one after AS. MariaDB accepts only the one after AS, and before 11.6 only the
// one with the account's name.
// https://dev.mysql.com/doc/refman/8.4/en/socket-pluggable-authentication.html
// https://mariadb.com/docs/server/reference/plugins/authentication-plugins/authentication-plugin-unix-socket
func SignInHelp(s Server, user string) string {
	mapped := s.Flavour == MySQL || s.AtLeast(11, 6, 0)
	switch {
	case user == Root && mapped:
		return "Use the account vernimp instead: run the command without --database-account and follow what it says."
	case user == Root:
		return "This release cannot give the agent an account of its own. Ask the database administrator whether root may sign in through the socket (unix_socket)."
	case !mapped:
		return "MariaDB can give the agent an account of its own only from 11.6. If root signs in through the socket of this server, which is the default since 10.4, add --database-account root."
	case s.Flavour == MariaDB:
		return "Let a database administrator create the account. Only the root user of this computer can use it: " +
			"CREATE USER 'vernimp'@'localhost' IDENTIFIED VIA unix_socket AS 'root'; " +
			"GRANT RELOAD ON *.* TO 'vernimp'@'localhost';"
	}
	return "Let a database administrator create the account. The root user of this computer can use it, and so can an operating system user named vernimp. " +
		"First run on this computer: getent passwd vernimp. If it prints a line, that user exists: do not create the account. " +
		"Otherwise run in the database: " +
		"CREATE USER 'vernimp'@'localhost' IDENTIFIED WITH auth_socket AS 'root'; " +
		"GRANT CONNECTION_ADMIN ON *.* TO 'vernimp'@'localhost'; " +
		"Only if the plugin auth_socket is not active yet (SHOW PLUGINS lists it), run this before them: " +
		"INSTALL PLUGIN auth_socket SONAME 'auth_socket.so'; " +
		"Never create an operating system user named vernimp later."
}

// Target is one delivery to one server.
type Target struct {
	User string
	// Cert and Key are the delivered files with these roles. One file can have
	// both. Files are all files of the delivery.
	Cert, Key string
	Files     []string
	// Want is the certificate of this delivery, from its own record and never
	// from a file that could have changed since.
	Want *x509.Certificate
	// Dial connects to the socket of the server of this unit.
	Dial func(ctx context.Context) (net.Conn, error)
	// Real follows symbolic links in a path of the server. Nil keeps the path.
	Real func(name string) string
	// BeforeReload records intent after sign-in and the settings check.
	// An error prevents the statement from being sent.
	BeforeReload func() error
}

func (t Target) open(ctx context.Context, config *tls.Config) (*Conn, error) {
	conn, err := dial(ctx, t.Dial)
	if err != nil {
		return nil, err
	}
	c, err := Open(ctx, conn, t.User, config)
	switch {
	case err == nil:
		return c, nil
	case errors.Is(err, ErrSignIn):
		return nil, refuse(CodeSignIn, "The server refused the sign-in of %s through the local socket.", t.User)
	case errors.Is(err, ErrNoTLS):
		return nil, noTLS()
	case errors.Is(err, netguard.ErrUntrusted):
		return nil, err
	}
	return nil, unclear("to the sign-in", err)
}

func dial(ctx context.Context, connect func(context.Context) (net.Conn, error)) (net.Conn, error) {
	conn, err := connect(ctx)
	var r *Refusal
	if err != nil && !errors.As(err, &r) {
		return nil, refuse(CodeReach, "The agent did not reach the server: %v.", err)
	}
	return conn, err
}

func noTLS() error {
	return refuse(CodeNoTLS, "The server does not offer TLS on its local socket, so the agent cannot see its certificate. Turn TLS on with ssl_cert and ssl_key.")
}

func tooOld(s Server) error {
	return refuse(CodeVersion, "%s %s cannot load new certificate files while it runs. MySQL needs 8.0.16 and MariaDB 10.4.1 or later. Update the server, or deliver the files only and restart it yourself.", label(s), s.Release())
}

// settings asks the server which files it uses now, and refuses unless each
// delivered file has exactly the role it was made for. A relative path is
// relative to the data directory. Values set at runtime, for example with SET
// PERSIST, count, because the statement reads them.
func (t Target) settings(c *Conn) error {
	s := c.Server()
	switch {
	case s.Reload() == "":
		return tooOld(s)
	case !s.TLS:
		return noTLS()
	}
	row, err := c.Row("SELECT @@GLOBAL.ssl_cert, @@GLOBAL.ssl_key, @@GLOBAL.ssl_ca, @@GLOBAL.ssl_crl, @@GLOBAL.ssl_capath, @@GLOBAL.ssl_crlpath, @@GLOBAL.datadir", 7)
	if err != nil {
		return unclear("to the question for its certificate files", err)
	}
	datadir := row[6]
	if cert, key := t.resolve(row[0], datadir), t.resolve(row[1], datadir); cert == "" || key == "" || cert != t.Cert || key != t.Key {
		return refuse(CodeFiles, "The running server uses other files as its certificate or key than this delivery. SHOW VARIABLES LIKE 'ssl_%%' lists them, also those set with SET PERSIST. Deliver to exactly these files, each in its role.")
	}
	used := slices.ContainsFunc(row[2:4], func(name string) bool { return slices.Contains(t.Files, t.resolve(name, datadir)) })
	for _, name := range row[4:6] {
		dir := t.resolve(name, datadir)
		used = used || dir != "" && slices.ContainsFunc(t.Files, func(file string) bool { return path.Dir(file) == dir })
	}
	if used {
		return refuse(CodeShared, "The server also uses a file of this delivery, or its directory, to decide which client certificates it trusts (ssl_ca, ssl_capath, ssl_crl or ssl_crlpath). The delivery would change that. Give these settings files of their own.")
	}
	if s.Flavour != MySQL || !s.AtLeast(8, 0, 21) {
		return nil
	}
	admin, err := c.Row("SELECT @@GLOBAL.admin_ssl_cert, @@GLOBAL.admin_ssl_key, @@GLOBAL.admin_ssl_ca, @@GLOBAL.admin_ssl_crl", 4)
	if err != nil {
		return unclear("to the question for the files of its administrative interface", err)
	}
	if slices.ContainsFunc(admin, func(name string) bool { return slices.Contains(t.Files, t.resolve(name, datadir)) }) {
		return refuse(CodeShared, "The administrative interface of the server names a file of this delivery (admin_ssl_cert, admin_ssl_key, admin_ssl_ca or admin_ssl_crl). The agent does not load that interface and cannot see its certificate. Give it files of its own, or clear the settings so that it uses the main ones.")
	}
	return nil
}

func (t Target) resolve(name, datadir string) string {
	switch {
	case name == "":
		return ""
	case path.IsAbs(name):
		name = path.Clean(name)
	case path.IsAbs(datadir):
		name = path.Join(datadir, name)
	default:
		return ""
	}
	if t.Real != nil {
		return t.Real(name)
	}
	return name
}

// Load checks the running settings, sends one reload and verifies the result
// on a fresh connection. Only an ERR response to Exec on the sending connection
// is CodeReload. A login, settings or read-back failure cannot reject a reload.
func Load(ctx context.Context, t Target) error {
	c, err := t.observed(ctx, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := t.settings(c); err != nil {
		return err
	}
	statement := c.Server().Reload()
	if t.BeforeReload != nil {
		if err := t.BeforeReload(); err != nil {
			return err
		}
	}
	if err := c.Exec(statement); err != nil {
		var s *ServerError
		if !errors.As(err, &s) {
			return unclear("to "+statement+". It may have loaded the files or still do so", err)
		}
		const denied = 1227 // ER_SPECIFIC_ACCESS_DENIED_ERROR
		if s.Code == denied {
			right := map[string]string{MySQL: "CONNECTION_ADMIN", MariaDB: "RELOAD"}[c.Server().Flavour]
			return refuse(CodeReload, "The server refused %s with error %d: %s does not have the right %s.", statement, s.Code, t.User, right)
		}
		return refuse(CodeReload, "The server refused %s with error %d. Its error log has the reason. Often the server cannot read the key.", statement, s.Code)
	}
	c.Close()
	seen, err := t.pinned(ctx, t.Want)
	if err == nil {
		defer seen.Close()
	}
	// A renewal can keep the key, so the whole certificate counts.
	if errors.Is(err, netguard.ErrUntrusted) || err == nil && !seen.Presented().Equal(t.Want) {
		return refuse(CodePresented, "After loading, the server presents another certificate than the one of this delivery.")
	}
	if err != nil {
		return err
	}
	return t.settings(seen)
}

// Look returns the certificate that the server presents to a new connection. It
// changes nothing. If t names the files of a delivery, it also reports whether
// the running server uses exactly these, each in its role. A known certificate
// saves a second connection.
func Look(ctx context.Context, t Target, known *x509.Certificate) (leaf *x509.Certificate, uses bool, err error) {
	c, err := t.observed(ctx, known)
	if err != nil {
		return nil, false, err
	}
	defer c.Close()
	if t.Cert == "" {
		return c.Presented(), false, nil
	}
	err = t.settings(c)
	return c.Presented(), err == nil, err
}

// observed signs in over TLS with the known pin or the one the unit just
// presented on its local socket. The reload uses this same connection.
func (t Target) observed(ctx context.Context, known *x509.Certificate) (*Conn, error) {
	c, err := (*Conn)(nil), error(netguard.ErrUntrusted)
	if known != nil {
		c, err = t.pinned(ctx, known)
	}
	if errors.Is(err, netguard.ErrUntrusted) {
		conn, err := dial(ctx, t.Dial)
		if err != nil {
			return nil, err
		}
		_, leaf, err := Observe(ctx, conn)
		if errors.Is(err, ErrNoTLS) {
			return nil, noTLS()
		} else if err != nil {
			return nil, unclear("to a connection with TLS", err)
		}
		return t.signInObserved(ctx, leaf)
	}
	return c, err
}

// A stale saved pin can trigger observation. A mismatch immediately after
// observation is a change during the check and must end this attempt.
func (t Target) signInObserved(ctx context.Context, leaf *x509.Certificate) (*Conn, error) {
	c, err := t.pinned(ctx, leaf)
	if errors.Is(err, netguard.ErrUntrusted) {
		return nil, refuse(CodeAnswer, "The server changed its certificate during the check. Run the command again.")
	}
	return c, err
}

// pinned signs in over TLS to a server that presents the key of this certificate.
func (t Target) pinned(ctx context.Context, cert *x509.Certificate) (*Conn, error) {
	config, err := netguard.DeviceTLS("", []string{pki.SPKIFingerprint(cert)}, "", nil)
	if err != nil {
		return nil, err
	}
	return t.open(ctx, config)
}

func label(s Server) string {
	if s.Flavour == MariaDB {
		return "MariaDB"
	}
	return "MySQL"
}

// Account is the check when an administrator allows the unit. It signs in with
// this one account over TLS, as every later look does, and checks the release.
// Nothing is changed in the server, and nothing is asked about files, because
// no delivery exists yet.
func Account(ctx context.Context, connect func(context.Context) (net.Conn, error), user string) error {
	conn, err := dial(ctx, connect)
	if err != nil {
		return err
	}
	s, leaf, err := Observe(ctx, conn)
	switch {
	case s.Version != "" && s.Reload() == "":
		return tooOld(s)
	case errors.Is(err, ErrNoTLS):
		return noTLS()
	case err != nil:
		return unclear("to a connection with TLS", err)
	}
	c, err := Target{User: user, Dial: connect}.signInObserved(ctx, leaf)
	switch {
	case CodeOf(err) == CodeSignIn:
		return refuse(CodeSignIn, "%s %s", err.Error(), SignInHelp(s, user))
	case err != nil:
		return err
	}
	c.Close()
	return nil
}
