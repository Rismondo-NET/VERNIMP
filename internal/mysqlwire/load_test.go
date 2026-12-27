package mysqlwire_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/mysqlwire"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/mysqldouble"
)

const (
	certPath = "/etc/mysql/tls/server.pem"
	keyPath  = "/etc/mysql/tls/server.key"
)

// world is one server and the certificate file on its disk.
type world struct {
	t      *testing.T
	server *mysqldouble.Server
	mu     sync.Mutex
	file   *tls.Certificate // what the certificate file holds
	addr   string
}

func newWorld(t *testing.T, version string) *world {
	t.Helper()
	old := certificate(t, "db.example.test", 1)
	w := &world{t: t, file: old, server: &mysqldouble.Server{Version: version, Certificate: old, Users: []string{"root"},
		Variables: map[string]string{"ssl_cert": certPath, "ssl_key": keyPath, "datadir": "/var/lib/mysql/", "admin_ssl_cert": ""}}}
	// A working reload reads the file, as the servers do.
	w.server.Reload = func(string) int {
		w.mu.Lock()
		file := w.file
		w.mu.Unlock()
		w.server.Set(func(s *mysqldouble.Server) { s.Certificate = file })
		return 0
	}
	return w
}

func certificate(t *testing.T, name string, serial int64) *tls.Certificate {
	t.Helper()
	c, err := mysqldouble.Certificate(name, serial)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *world) deliver(serial int64) *tls.Certificate {
	c := certificate(w.t, "db.example.test", serial)
	w.mu.Lock()
	w.file = c
	w.mu.Unlock()
	return c
}

// target starts the double on its first use. Until then a test changes the
// double without its lock.
func (w *world) target() mysqlwire.Target {
	if w.addr == "" {
		addr, stop, err := w.server.Listen()
		if err != nil {
			w.t.Fatal(err)
		}
		w.addr = addr
		w.t.Cleanup(stop)
	}
	return mysqlwire.Target{User: "root", Paths: []string{certPath, keyPath},
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", w.addr)
		},
		Read: func(name string) ([]byte, error) {
			if name != certPath {
				return nil, os.ErrNotExist
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			return pki.EncodeCertificatesPEM(w.file.Leaf), nil
		}}
}

func presented(w *world) (c *tls.Certificate) {
	w.server.Set(func(s *mysqldouble.Server) { c = s.Certificate })
	return c
}

func code(t *testing.T, err error, want int) {
	t.Helper()
	if err == nil || mysqlwire.CodeOf(err) != want {
		t.Fatalf("error %v (code %d), want code %d", err, mysqlwire.CodeOf(err), want)
	}
}

func TestLoadBothFlavours(t *testing.T) {
	for _, tc := range []struct {
		version, statement string
		switching          bool
	}{
		{"8.0.36", "ALTER INSTANCE RELOAD TLS", false},
		{"8.0.36-28", "ALTER INSTANCE RELOAD TLS", false}, // Percona Server
		{"8.4.3", "ALTER INSTANCE RELOAD TLS", false},
		{"5.5.5-10.11.6-MariaDB-0+deb12u1", "FLUSH SSL", true},
		{"11.4.2-MariaDB", "FLUSH SSL", true},
	} {
		t.Run(tc.version, func(t *testing.T) {
			w := newWorld(t, tc.version)
			w.server.AuthSwitch = tc.switching
			target := w.target()
			if err := mysqlwire.Check(context.Background(), target); err != nil {
				t.Fatalf("check: %v", err)
			}
			next := w.deliver(2)
			if err := mysqlwire.Load(context.Background(), target); err != nil {
				t.Fatalf("load: %v", err)
			}
			if presented(w) != next || !slices.Contains(w.server.Ran(), tc.statement) {
				t.Fatalf("statements %q", w.server.Ran())
			}
		})
	}
}

func TestCheckRefusals(t *testing.T) {
	t.Run("sign-in refused", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Users = nil
		code(t, mysqlwire.Check(context.Background(), w.target()), mysqlwire.CodeSignIn)
		if help := mysqlwire.SignInHelp(mysqlwire.MySQL); !strings.Contains(help, "IDENTIFIED WITH auth_socket AS 'root'") || strings.Contains(help, "PASSWORD") {
			t.Fatal(help)
		}
	})
	t.Run("too old", func(t *testing.T) {
		for _, v := range []string{"8.0.15", "5.7.44", "5.5.5-10.3.39-MariaDB"} {
			w := newWorld(t, v)
			code(t, mysqlwire.Check(context.Background(), w.target()), mysqlwire.CodeVersion)
		}
	})
	t.Run("no TLS on the socket", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Certificate = nil
		code(t, mysqlwire.Check(context.Background(), w.target()), mysqlwire.CodeNoTLS)
	})
	t.Run("set at runtime to other files", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Variables["ssl_cert"] = "/var/lib/mysql/persisted.pem"
		code(t, mysqlwire.Check(context.Background(), w.target()), mysqlwire.CodeFiles)
	})
	t.Run("relative to the data directory", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Variables["ssl_cert"], w.server.Variables["ssl_key"] = "server-cert.pem", "server-key.pem"
		target := w.target()
		target.Paths = []string{"/var/lib/mysql/server-cert.pem", "/var/lib/mysql/server-key.pem"}
		if err := mysqlwire.Check(context.Background(), target); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLoadFailures(t *testing.T) {
	t.Run("bad file keeps the previous context", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		old := presented(w)
		w.server.Reload = func(string) int { return 3159 }
		w.deliver(2)
		code(t, mysqlwire.Load(context.Background(), w.target()), mysqlwire.CodeReload)
		if presented(w) != old {
			t.Fatal("certificate changed")
		}
	})
	t.Run("statement unknown", func(t *testing.T) {
		w := newWorld(t, "5.5.5-10.4.0-MariaDB")
		code(t, mysqlwire.Load(context.Background(), w.target()), mysqlwire.CodeVersion)
		if len(w.server.Ran()) != 1 { // only the question for the files
			t.Fatalf("ran %q", w.server.Ran())
		}
		w = newWorld(t, "8.0.36")
		w.server.Reload = func(string) int { return 1064 }
		code(t, mysqlwire.Load(context.Background(), w.target()), mysqlwire.CodeReload)
	})
	t.Run("previous certificate still presented", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Reload = func(string) int { return 0 }
		w.deliver(2)
		code(t, mysqlwire.Load(context.Background(), w.target()), mysqlwire.CodePresented)
	})
	t.Run("same key, other certificate", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Reload = func(string) int { return 0 }
		renewed, err := mysqldouble.Renew(presented(w), 2)
		if err != nil {
			t.Fatal(err)
		}
		w.mu.Lock()
		w.file = renewed
		w.mu.Unlock()
		code(t, mysqlwire.Load(context.Background(), w.target()), mysqlwire.CodePresented)
	})
	t.Run("rollback is proven the same way", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		old := presented(w)
		w.server.Reload = func(string) int { return 0 } // does not load the new file
		w.deliver(2)
		code(t, mysqlwire.Load(context.Background(), w.target()), mysqlwire.CodePresented)
		w.mu.Lock()
		w.file = old // the agent put the previous file back
		w.mu.Unlock()
		if err := mysqlwire.Load(context.Background(), w.target()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("administrative interface with the same file", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Variables["admin_ssl_cert"] = certPath
		w.deliver(2)
		if err := mysqlwire.Load(context.Background(), w.target()); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(w.server.Ran(), "ALTER INSTANCE RELOAD TLS FOR CHANNEL mysql_admin") {
			t.Fatalf("ran %q", w.server.Ran())
		}
	})
	t.Run("answer arrives too late", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		target := mysqlwire.Target{User: "root", Paths: []string{certPath, keyPath},
			Dial: func(context.Context) (net.Conn, error) {
				client, server := net.Pipe()
				t.Cleanup(func() { server.Close() })
				cancel() // the server never answers, and the caller gives up
				return client, nil
			}}
		err := mysqlwire.Load(ctx, target)
		code(t, err, mysqlwire.CodeAnswer)
	})
	t.Run("socket of another server", func(t *testing.T) {
		target := mysqlwire.Target{User: "root", Dial: func(context.Context) (net.Conn, error) { return nil, errors.New("no socket of mysql.service") }}
		code(t, mysqlwire.Check(context.Background(), target), mysqlwire.CodeReach)
	})
}

func TestAccount(t *testing.T) {
	w := newWorld(t, "8.0.36")
	dial := w.target().Dial
	if user, err := mysqlwire.Account(context.Background(), dial); err != nil || user != "root" {
		t.Fatalf("root: %q %v", user, err)
	}
	// MySQL from Oracle's packages: root has a password, the administrator
	// created the local account.
	w.server.Set(func(s *mysqldouble.Server) { s.Users, s.Signins = []string{"vernimp"}, nil })
	if user, err := mysqlwire.Account(context.Background(), dial); err != nil || user != "vernimp" || w.server.SignedIn("root") != 1 {
		t.Fatalf("vernimp: %q %v %v", user, err, w.server.SignedIn("root"))
	}
	w.server.Set(func(s *mysqldouble.Server) { s.Users = nil })
	_, err := mysqlwire.Account(context.Background(), dial)
	code(t, err, mysqlwire.CodeSignIn)
	if !strings.Contains(err.Error(), "CREATE USER 'vernimp'@'localhost' IDENTIFIED WITH auth_socket AS 'root'") {
		t.Fatal(err)
	}
	m := newWorld(t, "5.5.5-10.11.6-MariaDB")
	m.server.Users = nil
	if _, err := mysqlwire.Account(context.Background(), m.target().Dial); !strings.Contains(fmt.Sprint(err), "unix_socket") {
		t.Fatal(err)
	}
	old := newWorld(t, "5.7.44")
	_, err = mysqlwire.Account(context.Background(), old.target().Dial)
	code(t, err, mysqlwire.CodeVersion)
}
