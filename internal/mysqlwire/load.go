package mysqlwire

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"path"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// Exit codes of the agent's test and activation for this service. The journal
// of the root service has the text; the console gets only the code.
const (
	CodeSignIn    = 10 // the socket sign-in was refused
	CodeVersion   = 11 // the release has no statement that reloads TLS
	CodeNoTLS     = 12 // TLS is off or not offered on the socket
	CodeFiles     = 13 // the server uses other files than this delivery
	CodeReach     = 14 // no socket of this unit answered
	CodeReload    = 20 // the server refused to load the files
	CodePresented = 21 // after loading, the server presents another certificate
	CodeAnswer    = 22 // no clear answer from the server
)

// Accounts returns the names the agent signs in with, in this order. root is the
// account of the Debian, Ubuntu and MariaDB packages that signs in through the
// socket. vernimp is the account an administrator creates where root needs a
// password, see SignInHelp.
func Accounts() []string { return []string{"root", "vernimp"} }

// Refusal is a reason not to go on, with the exit code and a plain text.
type Refusal struct {
	Code int
	Text string
}

func (r *Refusal) Error() string { return r.Text }

func refuse(code int, format string, args ...any) error {
	return &Refusal{Code: code, Text: fmt.Sprintf(format, args...)}
}

// CodeOf returns the exit code for an error of Check or Load.
func CodeOf(err error) int {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return CodeAnswer
}

// SignInHelp says what is missing where the server refuses root and vernimp
// on the socket. It contains no password.
func SignInHelp(flavour string) string {
	if flavour == MariaDB {
		return "MariaDB lets root sign in through the local socket only with the unix_socket method. " +
			"Add it without removing the password: ALTER USER 'root'@'localhost' IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD('the current password');"
	}
	return "MySQL lets root sign in only with a password. Create a local account that only the root user of this computer can use: " +
		"INSTALL PLUGIN auth_socket SONAME 'auth_socket.so'; " +
		"CREATE USER 'vernimp'@'localhost' IDENTIFIED WITH auth_socket AS 'root'; " +
		"GRANT CONNECTION_ADMIN ON *.* TO 'vernimp'@'localhost';"
}

// Target is one delivery to one server.
type Target struct {
	User string
	// Paths are the files of the delivery. The server must use two of them as
	// its certificate and key.
	Paths []string
	// Dial connects to the socket of the server of this unit.
	Dial func(ctx context.Context) (net.Conn, error)
	// Read returns a file as it is on the disk now.
	Read func(name string) ([]byte, error)
}

func (t Target) open(ctx context.Context, config *tls.Config) (*Conn, error) {
	conn, err := t.Dial(ctx)
	if err != nil {
		var r *Refusal
		if errors.As(err, &r) {
			return nil, err
		}
		return nil, refuse(CodeReach, "No socket of this server answered: %v", err)
	}
	c, err := Open(ctx, conn, t.User, config)
	switch {
	case errors.Is(err, ErrSignIn):
		return nil, refuse(CodeSignIn, "The server refused the sign-in of %s through the local socket.", t.User)
	case errors.Is(err, ErrNoTLS):
		return nil, refuse(CodeNoTLS, "The server does not offer TLS on its local socket, so the agent cannot see its certificate. Check that TLS is on (have_ssl) and that the socket accepts it.")
	case errors.Is(err, netguard.ErrUntrusted):
		return nil, refuse(CodePresented, "The server presents another certificate than the one in its certificate file.")
	case err != nil:
		return nil, refuse(CodeAnswer, "The server gave no clear answer: %v", err)
	}
	return c, nil
}

// files asks the server which certificate and key it uses now. A relative
// path is relative to the data directory. Values set at runtime, for example
// with SET PERSIST, count, because the reload reads them.
func files(c *Conn, paths []string) (cert, key string, err error) {
	rows, err := c.Query("SELECT @@GLOBAL.ssl_cert, @@GLOBAL.ssl_key, @@GLOBAL.datadir")
	if err != nil || len(rows) != 1 || len(rows[0]) != 3 {
		return "", "", refuse(CodeAnswer, "The server did not name its certificate files: %v", err)
	}
	cert, key = resolve(rows[0][0], rows[0][2]), resolve(rows[0][1], rows[0][2])
	if cert == "" || key == "" || !slices.Contains(paths, cert) || !slices.Contains(paths, key) {
		return "", "", refuse(CodeFiles, "The server uses %q and %q, which are not the files of this delivery. Deliver to the files that ssl_cert and ssl_key name, also those set with SET PERSIST.", rows[0][0], rows[0][1])
	}
	return cert, key, nil
}

func resolve(name, datadir string) string {
	switch {
	case name == "":
		return ""
	case path.IsAbs(name):
		return path.Clean(name)
	case path.IsAbs(datadir):
		return path.Join(datadir, name)
	}
	return ""
}

// Check is the test before the server loads anything. The new files are on the
// disk already, and nothing is changed in the server.
func Check(ctx context.Context, t Target) error {
	c, err := t.open(ctx, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	s := c.Server()
	if s.Reload() == "" {
		return refuse(CodeVersion, "%s %s cannot load new certificate files while it runs. MySQL needs 8.0.16 and MariaDB 10.4.1 or later.", label(s), s.Release())
	}
	if !s.TLS {
		return refuse(CodeNoTLS, "The server does not offer TLS on its local socket, so the agent cannot see its certificate.")
	}
	_, _, err = files(c, t.Paths)
	return err
}

// Load makes the server load its files again and then proves on a new
// connection that it presents the certificate that is in its file now. The same
// call after a rollback proves that the previous certificate is back.
func Load(ctx context.Context, t Target) error {
	c, err := t.open(ctx, nil)
	if err != nil {
		return err
	}
	s := c.Server()
	cert, _, err := files(c, t.Paths)
	if err == nil && s.Reload() == "" {
		err = refuse(CodeVersion, "%s %s has no statement that loads new certificate files.", label(s), s.Release())
	}
	if err == nil {
		err = reload(c, s, cert)
	}
	c.Close()
	if err != nil {
		return err
	}
	raw, err := t.Read(cert)
	if err != nil {
		return refuse(CodeAnswer, "The certificate file %s could not be read: %v", cert, err)
	}
	certs, err := pki.ParseCertificatesPEM(raw)
	if err != nil || len(certs) == 0 {
		return refuse(CodeAnswer, "The certificate file %s holds no certificate.", cert)
	}
	want := certs[0]
	config, err := netguard.DeviceTLS("", []string{pki.SPKIFingerprint(want)}, "", nil)
	if err != nil {
		return refuse(CodeAnswer, "%v", err)
	}
	seen, err := t.open(ctx, config)
	if err != nil {
		return err
	}
	defer seen.Close()
	if got := seen.Presented(); got == nil || !bytes.Equal(got.Raw, want.Raw) {
		return refuse(CodePresented, "After loading, the server presents another certificate than the one in %s.", cert)
	}
	return nil
}

// reload runs the statement. MySQL keeps a context of its own for the
// administrative interface if admin_ssl_cert is set. If it names the same
// file, that context is loaded too. VERNIMP does not see what it presents.
func reload(c *Conn, s Server, cert string) error {
	statements := []string{s.Reload()}
	if s.Flavour == MySQL && s.AtLeast(8, 0, 21) {
		rows, err := c.Query("SELECT @@GLOBAL.admin_ssl_cert, @@GLOBAL.datadir")
		if err != nil || len(rows) != 1 || len(rows[0]) != 2 {
			return refuse(CodeAnswer, "The server did not name the certificate of its administrative interface: %v", err)
		}
		if resolve(rows[0][0], rows[0][1]) == cert {
			statements = append(statements, "ALTER INSTANCE RELOAD TLS FOR CHANNEL mysql_admin")
		}
	}
	for _, statement := range statements {
		if err := c.Exec(statement); err != nil {
			var server *ServerError
			if errors.As(err, &server) {
				return refuse(CodeReload, "The server refused %s and keeps its previous certificate: %s", statement, server.Message)
			}
			return refuse(CodeAnswer, "No clear answer to %s: %v", statement, err)
		}
	}
	return nil
}

func label(s Server) string {
	if s.Flavour == MariaDB {
		return "MariaDB"
	}
	return "MySQL"
}

// Account is the check when an administrator allows the unit. It finds the
// first name of Accounts that the server lets in through the socket, and checks
// the release and TLS. Nothing is changed in the server, and nothing is asked
// about files, because no delivery exists yet.
func Account(ctx context.Context, dial func(context.Context) (net.Conn, error)) (string, error) {
	flavour := MySQL
	for _, user := range Accounts() {
		conn, err := dial(ctx)
		if err != nil {
			var r *Refusal
			if errors.As(err, &r) {
				return "", err
			}
			return "", refuse(CodeReach, "No socket of this server answered: %v", err)
		}
		c, err := Open(ctx, conn, user, nil)
		var signIn *SignInError
		if errors.As(err, &signIn) {
			flavour = signIn.Server.Flavour
			continue
		}
		if err != nil {
			return "", refuse(CodeAnswer, "The server gave no clear answer: %v", err)
		}
		s := c.Server()
		c.Close()
		switch {
		case s.Reload() == "":
			return "", refuse(CodeVersion, "%s %s cannot load new certificate files while it runs. MySQL needs 8.0.16 and MariaDB 10.4.1 or later. Update the server, or deliver the files only and restart it yourself.", label(s), s.Release())
		case !s.TLS:
			return "", refuse(CodeNoTLS, "%s does not offer TLS on its local socket. Turn TLS on with ssl_cert and ssl_key, then allow the unit again.", label(s))
		}
		return user, nil
	}
	return "", refuse(CodeSignIn, "The server lets neither root nor vernimp sign in through the local socket without a password. %s", SignInHelp(flavour))
}
