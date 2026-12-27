package mysqlwire_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/mysqlwire"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/mysqldouble"
)

const (
	certPath = "/etc/mysql/tls/server.pem"
	keyPath  = "/etc/mysql/tls/server.key"
	settings = "SELECT @@GLOBAL.ssl_cert, @@GLOBAL.ssl_key, @@GLOBAL.ssl_ca, @@GLOBAL.ssl_crl, @@GLOBAL.ssl_capath, @@GLOBAL.ssl_crlpath, @@GLOBAL.datadir"
	admin    = "SELECT @@GLOBAL.admin_ssl_cert, @@GLOBAL.admin_ssl_key, @@GLOBAL.admin_ssl_ca, @@GLOBAL.admin_ssl_crl"
	number   = "SELECT CONNECTION_ID()"
)

// world is one server, with the certificate it has and the one of a delivery.
type world struct {
	t        *testing.T
	server   *mysqldouble.Server
	old, new *tls.Certificate
	addr     string
	sent     []uint64
}

func newWorld(t *testing.T, version string) *world {
	t.Helper()
	w := &world{t: t, old: certificate(t, 1), new: certificate(t, 2)}
	w.server = &mysqldouble.Server{Version: version, Certificate: w.old, Users: []string{"vernimp"}, Variables: map[string]string{
		"ssl_cert": certPath, "ssl_key": keyPath, "datadir": "/var/lib/mysql/",
		"ssl_ca": mysqldouble.Null, "ssl_crl": "", "ssl_capath": mysqldouble.Null, "ssl_crlpath": "",
		"admin_ssl_cert": mysqldouble.Null, "admin_ssl_key": mysqldouble.Null, "admin_ssl_ca": mysqldouble.Null, "admin_ssl_crl": mysqldouble.Null}}
	w.server.Reload = func(string) int { w.present(w.new); return 0 }
	return w
}

func (w *world) present(c *tls.Certificate) {
	w.server.Set(func(s *mysqldouble.Server) { s.Certificate = c })
}

func certificate(t *testing.T, serial int64) *tls.Certificate {
	t.Helper()
	c, err := mysqldouble.Certificate("db.example.test", serial)
	if err != nil {
		t.Fatal(err)
	}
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
	return mysqlwire.Target{User: "vernimp", Cert: certPath, Key: keyPath, Files: []string{certPath, keyPath}, Want: w.new.Leaf,
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", w.addr)
		},
		Sending: func(connection uint64) error { w.sent = append(w.sent, connection); return nil }}
}

func code(t *testing.T, err error, want int) {
	t.Helper()
	if err == nil || mysqlwire.CodeOf(err) != want {
		t.Fatalf("error %v (code %d), want code %d", err, mysqlwire.CodeOf(err), want)
	}
	if strings.Contains(err.Error(), mysqldouble.Diagnostic) {
		t.Fatalf("the text of the server reached the journal: %v", err)
	}
}

// These are all statements that a delivery sends, in this order.
func TestLoadSendsExactlyTheseStatements(t *testing.T) {
	for _, tc := range []struct {
		version   string
		want      []string
		switching bool
	}{
		{"8.0.20", []string{settings, settings, number, "ALTER INSTANCE RELOAD TLS"}, false},
		{"8.0.36-28", []string{settings, admin, settings, admin, number, "ALTER INSTANCE RELOAD TLS"}, false}, // Percona Server
		{"8.4.3", []string{settings, admin, settings, admin, number, "ALTER INSTANCE RELOAD TLS"}, false},
		{"5.5.5-10.11.6-MariaDB-0+deb12u1", []string{settings, settings, number, "FLUSH LOCAL SSL"}, true},
		{"11.8.2-MariaDB", []string{settings, settings, number, "FLUSH LOCAL SSL"}, true},
	} {
		t.Run(tc.version, func(t *testing.T) {
			w := newWorld(t, tc.version)
			w.server.AuthSwitch = tc.switching
			target := w.target()
			if err := mysqlwire.Check(t.Context(), target); err != nil {
				t.Fatalf("check: %v", err)
			}
			if err := mysqlwire.Load(t.Context(), target); err != nil {
				t.Fatalf("load: %v", err)
			}
			if got := w.server.Ran(); !slices.Equal(got, tc.want) || len(w.sent) != 1 || w.sent[0] == 0 {
				t.Fatalf("statements %q, connection %d", got, w.sent)
			}
		})
	}
}

func TestCheckRefusals(t *testing.T) {
	check := func(t *testing.T, version string, want int, change func(*world, *mysqlwire.Target)) {
		t.Helper()
		w := newWorld(t, version)
		target := w.target()
		w.server.Set(func(*mysqldouble.Server) { change(w, &target) })
		if err := mysqlwire.Check(t.Context(), target); want != 0 {
			code(t, err, want)
		} else if err != nil {
			t.Fatal(err)
		}
		if want != 0 { // the load repeats the check and sends nothing
			code(t, mysqlwire.Load(t.Context(), target), want)
			if len(w.sent) != 0 {
				t.Fatal("the statement was sent")
			}
		}
	}
	set := func(name, value string) func(*world, *mysqlwire.Target) {
		return func(w *world, _ *mysqlwire.Target) { w.server.Variables[name] = value }
	}
	const mysql, mariadb = "8.4.3", "5.5.5-10.11.6-MariaDB"
	t.Run("sign-in", func(t *testing.T) {
		check(t, mysql, mysqlwire.CodeSignIn, func(w *world, _ *mysqlwire.Target) { w.server.Users = nil })
	})
	t.Run("too old", func(t *testing.T) {
		for _, v := range []string{"8.0.15", "5.7.44", "5.5.5-10.3.39-MariaDB"} {
			check(t, v, mysqlwire.CodeVersion, func(*world, *mysqlwire.Target) {})
		}
	})
	t.Run("no TLS", func(t *testing.T) {
		check(t, mysql, mysqlwire.CodeNoTLS, func(w *world, _ *mysqlwire.Target) { w.server.Certificate = nil })
	})
	t.Run("set at runtime", func(t *testing.T) {
		check(t, mysql, mysqlwire.CodeFiles, set("ssl_cert", "/var/lib/mysql/persisted.pem"))
	})
	t.Run("not set", func(t *testing.T) { check(t, mariadb, mysqlwire.CodeFiles, set("ssl_key", mysqldouble.Null)) })
	t.Run("long path", func(t *testing.T) { // its length takes more than one byte
		check(t, mysql, mysqlwire.CodeFiles, set("ssl_cert", "/srv/"+strings.Repeat("a", 400)))
	})
	t.Run("relative", func(t *testing.T) {
		check(t, mysql, 0, func(w *world, target *mysqlwire.Target) {
			w.server.Variables["ssl_cert"], w.server.Variables["ssl_key"] = "server-cert.pem", "server-key.pem"
			target.Cert, target.Key = "/var/lib/mysql/server-cert.pem", "/var/lib/mysql/server-key.pem"
			target.Files = []string{target.Cert, target.Key}
		})
	})
	t.Run("one file for both", func(t *testing.T) {
		check(t, mysql, 0, func(w *world, target *mysqlwire.Target) {
			w.server.Variables["ssl_key"], target.Key, target.Files = certPath, certPath, []string{certPath}
		})
	})
	t.Run("roles swapped", func(t *testing.T) { // each file is in the delivery, but not for this use
		check(t, mysql, mysqlwire.CodeFiles, func(w *world, _ *mysqlwire.Target) {
			w.server.Variables["ssl_cert"], w.server.Variables["ssl_key"] = keyPath, certPath
		})
	})
	const chain = "/etc/mysql/tls/chain.pem"
	for name, value := range map[string]string{"ssl_ca": chain, "ssl_crl": chain, "ssl_capath": "/etc/mysql/tls/", "ssl_crlpath": "/etc/mysql/tls"} {
		t.Run("chain as "+name, func(t *testing.T) { // would change which clients the server trusts
			for _, version := range []string{mysql, mariadb} {
				check(t, version, mysqlwire.CodeShared, func(w *world, target *mysqlwire.Target) {
					w.server.Variables[name] = value
					target.Files = append(target.Files, chain)
				})
			}
		})
	}
	t.Run("link to the chain", func(t *testing.T) {
		check(t, mysql, mysqlwire.CodeShared, func(w *world, target *mysqlwire.Target) {
			w.server.Variables["ssl_ca"] = "/etc/mysql/ca.pem"
			target.Files = append(target.Files, chain)
			target.Real = func(name string) string {
				if name == "/etc/mysql/ca.pem" {
					return chain
				}
				return name
			}
		})
	})
	for _, name := range []string{"admin_ssl_cert", "admin_ssl_key", "admin_ssl_ca", "admin_ssl_crl"} {
		t.Run(name, func(t *testing.T) { check(t, mysql, mysqlwire.CodeShared, set(name, keyPath)) })
	}
	t.Run("own files for the administrative interface", func(t *testing.T) {
		check(t, mysql, 0, set("admin_ssl_cert", "/etc/mysql/admin/server.pem"))
	})
}

func TestLoadFailures(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Reload = func(string) int { return 3159 }
		err := mysqlwire.Load(t.Context(), w.target())
		code(t, err, mysqlwire.CodeReload)
		if !strings.Contains(err.Error(), "error 3159") {
			t.Fatal(err)
		}
	})
	t.Run("right missing", func(t *testing.T) {
		for version, right := range map[string]string{"8.0.36": "CONNECTION_ADMIN", "11.8.2-MariaDB": "RELOAD"} {
			w := newWorld(t, version)
			w.server.Reload = func(string) int { return 1227 }
			err := mysqlwire.Load(t.Context(), w.target())
			code(t, err, mysqlwire.CodeReload)
			if !strings.Contains(err.Error(), "right "+right+".") {
				t.Fatal(err)
			}
		}
	})
	t.Run("previous certificate still presented", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Reload = func(string) int { return 0 }
		code(t, mysqlwire.Load(t.Context(), w.target()), mysqlwire.CodePresented)
	})
	t.Run("same key, other certificate", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Reload = func(string) int { return 0 }
		renewed, err := mysqldouble.Renew(w.old, 2)
		if err != nil {
			t.Fatal(err)
		}
		target := w.target()
		target.Want = renewed.Leaf
		code(t, mysqlwire.Load(t.Context(), target), mysqlwire.CodePresented)
	})
	t.Run("answer lost", func(t *testing.T) { // the server did it, and nobody heard
		w := newWorld(t, "8.0.36")
		w.server.Reload = func(string) int { w.present(w.new); return mysqldouble.Lost }
		target := w.target()
		code(t, mysqlwire.Load(t.Context(), target), mysqlwire.CodeAnswer)
		if leaf, uses, err := mysqlwire.Look(t.Context(), target, w.new.Leaf); !leaf.Equal(w.new.Leaf) || !uses || err != nil {
			t.Fatalf("look %v, %v", uses, err)
		}
	})
	t.Run("not recorded", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		target := w.target()
		target.Sending = func(uint64) error { return errors.New("disk full") }
		code(t, mysqlwire.Load(t.Context(), target), mysqlwire.CodeAnswer)
		if slices.Contains(w.server.Ran(), "ALTER INSTANCE RELOAD TLS") {
			t.Fatal("the statement was sent")
		}
	})
	t.Run("answer arrives too late", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		target := mysqlwire.Target{User: "vernimp", Dial: func(context.Context) (net.Conn, error) {
			client, server := net.Pipe()
			t.Cleanup(func() { server.Close() })
			cancel() // the server never answers, and the caller gives up
			return client, nil
		}}
		code(t, mysqlwire.Load(ctx, target), mysqlwire.CodeAnswer)
	})
	t.Run("socket of another server", func(t *testing.T) {
		target := mysqlwire.Target{User: "vernimp", Dial: func(context.Context) (net.Conn, error) { return nil, errors.New("no socket of mysql.service") }}
		code(t, mysqlwire.Check(t.Context(), target), mysqlwire.CodeReach)
	})
}

func TestLook(t *testing.T) {
	w := newWorld(t, "8.0.36")
	target := w.target()
	renewed, err := mysqldouble.Renew(w.old, 3) // the same key
	if err != nil {
		t.Fatal(err)
	}
	look := func(known *x509.Certificate, uses bool) {
		t.Helper()
		if leaf, got, err := mysqlwire.Look(t.Context(), target, known); !leaf.Equal(w.old.Leaf) || got != uses || err != nil {
			t.Fatalf("%v, uses %v, %v", leaf, got, err)
		}
	}
	for _, known := range []*x509.Certificate{nil, w.old.Leaf, w.new.Leaf, renewed.Leaf} {
		look(known, true)
	}
	w.server.Set(func(s *mysqldouble.Server) { s.Variables["ssl_key"] = "/srv/other.key" })
	look(w.old.Leaf, false)
	target.Cert = "" // nobody asks for the files
	ran := len(w.server.Ran())
	look(w.old.Leaf, false)
	if len(w.server.Ran()) != ran {
		t.Fatalf("ran %q", w.server.Ran())
	}
	w.server.Set(func(s *mysqldouble.Server) { s.Certificate = nil })
	_, _, err = mysqlwire.Look(t.Context(), target, w.old.Leaf)
	code(t, err, mysqlwire.CodeNoTLS)
}

func TestEnded(t *testing.T) {
	w := newWorld(t, "8.0.36")
	target := w.target()
	entered, leave := make(chan struct{}), make(chan struct{})
	w.server.Set(func(s *mysqldouble.Server) {
		s.Reload = func(string) int { close(entered); <-leave; w.present(w.new); return mysqldouble.Lost }
	})
	done := make(chan error)
	go func() { done <- mysqlwire.Load(context.Background(), target) }()
	<-entered
	if err := mysqlwire.Ended(t.Context(), target, w.sent[0]); !errors.Is(err, mysqlwire.ErrRunning) {
		t.Fatalf("while it runs: %v", err)
	}
	if ran := w.server.Ran(); !strings.HasPrefix(ran[len(ran)-1], "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID = ") || !strings.HasSuffix(ran[len(ran)-1], " AND USER = 'vernimp'") {
		t.Fatalf("ran %q", ran)
	}
	close(leave)
	code(t, <-done, mysqlwire.CodeAnswer)
	for { // the double forgets the connection just after it closed it
		if err := mysqlwire.Ended(t.Context(), target, w.sent[0]); err == nil {
			return
		} else if !errors.Is(err, mysqlwire.ErrRunning) {
			t.Fatal(err)
		}
	}
}

func TestAccount(t *testing.T) {
	account := func(t *testing.T, w *world, user string) error {
		return mysqlwire.Account(t.Context(), w.target().Dial, user)
	}
	t.Run("only the chosen one", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Users = []string{"vernimp", "root"}
		if err := account(t, w, "vernimp"); err != nil || w.server.SignedIn("root") != 0 || w.server.SignedIn("vernimp") != 1 {
			t.Fatalf("%v, root %d", err, w.server.SignedIn("root"))
		}
		if err := account(t, w, "root"); err != nil || w.server.SignedIn("vernimp") != 1 {
			t.Fatal(err)
		}
	})
	t.Run("TLS does not work", func(t *testing.T) { // it is offered, but the handshake fails
		w := newWorld(t, "8.0.36")
		w.server.Certificate = &tls.Certificate{}
		code(t, account(t, w, "vernimp"), mysqlwire.CodeAnswer)
	})
	t.Run("no TLS", func(t *testing.T) {
		w := newWorld(t, "8.0.36")
		w.server.Certificate = nil
		code(t, account(t, w, "vernimp"), mysqlwire.CodeNoTLS)
	})
	t.Run("too old", func(t *testing.T) { code(t, account(t, newWorld(t, "5.7.44"), "root"), mysqlwire.CodeVersion) })
	for _, tc := range []struct{ version, user, want string }{
		{"8.0.36", "vernimp", "CREATE USER 'vernimp'@'localhost' IDENTIFIED WITH auth_socket AS 'root'; GRANT CONNECTION_ADMIN ON *.* TO"},
		{"8.0.36", "vernimp", "Only if the plugin auth_socket is not active yet (SHOW PLUGINS lists it), run this before them: INSTALL PLUGIN"},
		{"8.0.36", "vernimp", "First run on this computer: getent passwd vernimp."},
		{"11.8.2-MariaDB", "vernimp", "IDENTIFIED VIA unix_socket AS 'root'; GRANT RELOAD ON *.* TO"},
		{"5.5.5-10.11.6-MariaDB", "vernimp", "add --database-account root"},
		{"5.5.5-10.11.6-MariaDB", "root", "Ask the database administrator"},
		{"8.0.36", "root", "without --database-account"},
	} {
		w := newWorld(t, tc.version)
		w.server.Users = nil
		err := account(t, w, tc.user)
		code(t, err, mysqlwire.CodeSignIn)
		if text := err.Error(); !strings.Contains(text, tc.want) || strings.Contains(text, "ALTER USER") || strings.Contains(text, "PASSWORD") {
			t.Errorf("%s, %s: %s", tc.version, tc.user, text)
		}
	}
}
