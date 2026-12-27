package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/mysqldouble"
)

const mysqlUnit = "mariadb.service"

// mysqlHost is a computer with one MariaDB: its configuration, its files, its
// socket and the root service of the agent.
type mysqlHost struct {
	files    linuxFiles
	reach    linuxMySQL
	server   *mysqldouble.Server
	unit     linuxUnit
	old, new *tls.Certificate
	journal  strings.Builder
}

func newMySQLHost(t *testing.T) *mysqlHost {
	t.Helper()
	s := newLinuxFileTest(t)
	h := &mysqlHost{files: s}
	var err error
	if h.old, err = mysqldouble.Certificate("db.example.test", 1); err != nil {
		t.Fatal(err)
	}
	if h.new, err = mysqldouble.Certificate("db.example.test", 2); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"/certs/db.pem":     mysqlPEM(h.old),
		"/certs/db.key":     "old key",
		"/etc/mysql/my.cnf": "[mysqld]\nsocket=/run/db.sock\nssl_cert=/certs/db.pem\nssl_key=/certs/db.key\n",
		"/run/keep":         "",
	} {
		file := filepath.Join(s.state, name)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h.server = &mysqldouble.Server{Version: "5.5.5-10.11.6-MariaDB", Certificate: h.old, Users: []string{"root"},
		Variables: map[string]string{"ssl_cert": "/certs/db.pem", "ssl_key": "/certs/db.key", "datadir": "/var/lib/mysql/"}}
	h.server.Reload = func(string) int { h.loadFile(t); return 0 }
	l, err := net.Listen("unix", filepath.Join(s.state, "run", "db.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.server.ServeAll(l))
	h.reach = linuxMySQL{root: s.state, peer: linuxPeerPID, parent: linuxParentPID, show: mysqlSystemd(os.Getpid(), "active")}
	if _, h.unit, err = (linuxServiceOptions{id: "mysql", unit: mysqlUnit, account: h.reach.account}).grant(t.Context(), nil, func([]string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if h.unit.Account != "root" || !h.unit.mysql(mysqlUnit) {
		t.Fatalf("grant %+v", h.unit)
	}
	// systemd starts the root service, which ends with the result of the step.
	config := linuxConfig{Units: map[string]linuxUnit{mysqlUnit: h.unit}}
	refused := linuxCommand(t.Context(), []string{"/bin/false"})
	h.files.run = func(ctx context.Context, args []string) error {
		instance := strings.TrimSuffix(strings.TrimPrefix(args[len(args)-1], linuxConfigTestPrefix), ".service")
		name, unit, activate, ok := config.mysqlStep(instance)
		if !ok || !slices.Equal(args[:4], []string{linuxSystemctl, "--no-ask-password", "start", "--"}) {
			t.Errorf("the agent ran %q", args)
			return refused
		}
		if h.reach.delivery(ctx, h.files.state, name, unit, activate, &h.journal) != nil {
			return refused
		}
		return nil
	}
	return h
}

func mysqlPEM(c *tls.Certificate) string { return string(pki.EncodeCertificatesPEM(c.Leaf)) }

func mysqlSystemd(pid int, state string) func(context.Context, []string) ([]byte, error) {
	return func(_ context.Context, args []string) ([]byte, error) {
		if args[2] == "list-units" {
			return []byte(mysqlUnit + " loaded active running db\n"), nil
		}
		return []byte("MainPID=" + strconv.Itoa(pid) + "\nId=" + mysqlUnit + "\nActiveState=" + state + "\n"), nil
	}
}

// loadFile is what the statement does in a server that works.
func (h *mysqlHost) loadFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(h.files.state, "certs", "db.pem"))
	if err != nil {
		t.Error(err)
	}
	c := h.old
	if string(raw) == mysqlPEM(h.new) {
		c = h.new
	}
	h.server.Set(func(s *mysqldouble.Server) { s.Certificate = c })
}

func (h *mysqlHost) deliver(t *testing.T) error {
	t.Helper()
	return h.files.apply(t.Context(), linuxTransaction{Binding: "test", Changes: []linuxChange{
		{Path: "/certs/db.pem", Before: linuxTestSnapshot(mysqlPEM(h.old)), After: linuxTestSnapshot(mysqlPEM(h.new))},
		{Path: "/certs/db.key", Before: linuxTestSnapshot("old key"), After: linuxTestSnapshot("new key")},
	}}, mysqlUnit, h.unit)
}

// check compares what the computer has after a delivery.
func (h *mysqlHost) check(t *testing.T, err, want error, file *tls.Certificate, key, journal string, statements int) {
	t.Helper()
	if !errors.Is(err, want) || want == nil && err != nil {
		t.Errorf("got %v, want %v\n%s", err, want, h.journal.String())
	}
	raw, _ := os.ReadFile(filepath.Join(h.files.state, "certs", "db.pem"))
	secret, _ := os.ReadFile(filepath.Join(h.files.state, "certs", "db.key"))
	if string(raw) != mysqlPEM(file) || string(secret) != key {
		t.Errorf("wrong files on the disk, key %q", secret)
	}
	var presented *tls.Certificate
	h.server.Set(func(s *mysqldouble.Server) { presented = s.Certificate })
	if presented != file {
		t.Error("the server presents another certificate than the file")
	}
	loads := 0
	for _, s := range h.server.Ran() {
		if s == "FLUSH SSL" {
			loads++
		}
	}
	if loads != statements || !strings.Contains(h.journal.String(), journal) {
		t.Errorf("%d loads, want %d; journal:\n%s", loads, statements, h.journal.String())
	}
	_, held := os.Stat(h.files.pending())
	if (held == nil) != errors.Is(want, errLinuxUnknown) {
		t.Errorf("held: %v", held)
	}
}

// The whole delivery on the computer: files, test, statement, proof on the
// socket, and the way back.
func TestLinuxMySQLDelivery(t *testing.T) {
	t.Parallel()
	t.Run("loaded", func(t *testing.T) {
		h := newMySQLHost(t)
		h.check(t, h.deliver(t), nil, h.new, "new key", "Activation finished.", 1)
	})
	t.Run("sign-in", func(t *testing.T) { // taken away after the permission
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) { s.Users = nil })
		h.check(t, h.deliver(t), errLinuxConfigTest, h.old, "old key", "Configuration test failed (exit 10).", 0)
	})
	t.Run("other files", func(t *testing.T) {
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) { s.Variables["ssl_cert"] = "/var/lib/mysql/other.pem" })
		h.check(t, h.deliver(t), errLinuxConfigTest, h.old, "old key", "(exit 13)", 0)
	})
	t.Run("stopped", func(t *testing.T) {
		h := newMySQLHost(t)
		h.reach.show = mysqlSystemd(0, "inactive")
		h.check(t, h.deliver(t), errLinuxConfigTest, h.old, "old key", "is not running", 0)
	})
	t.Run("not its socket", func(t *testing.T) { // another server answers there
		h := newMySQLHost(t)
		h.reach.show = mysqlSystemd(1, "active")
		h.reach.parent = func(int) int { return 0 }
		h.check(t, h.deliver(t), errLinuxConfigTest, h.old, "old key", "(exit 14)", 0)
	})
	t.Run("refused", func(t *testing.T) { // the server cannot read the new key
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) {
			s.Reload = func(string) int {
				if raw, _ := os.ReadFile(filepath.Join(h.files.state, "certs", "db.key")); string(raw) == "new key" {
					return 2026
				}
				return 0
			}
		})
		h.check(t, h.deliver(t), errLinuxActivation, h.old, "old key", "Activation failed (exit 20).", 2)
	})
	t.Run("not taken", func(t *testing.T) { // accepted, but the old one is presented
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) { s.Reload = func(string) int { return 0 } })
		h.check(t, h.deliver(t), errLinuxActivation, h.old, "old key", "Activation failed (exit 21).", 2)
	})
	t.Run("way back", func(t *testing.T) { // the server takes no statement at all any more
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) { s.Reload = func(string) int { return 2026 } })
		h.check(t, h.deliver(t), errLinuxUnknown, h.old, "old key", "(exit 20)", 2)
	})
	t.Run("no delivery", func(t *testing.T) {
		h := newMySQLHost(t)
		if err := h.reach.delivery(t.Context(), h.files.state, mysqlUnit, h.unit, true, io.Discard); !errors.Is(err, errLinuxUnit) || len(h.server.Ran()) != 0 {
			t.Errorf("%v, ran %q", err, h.server.Ran())
		}
	})
}

// The stored permission keeps the account, and an agent that does not know it
// leaves the unit out.
func TestLinuxMySQLGrantIsStored(t *testing.T) {
	t.Parallel()
	unit := linuxUnit{Profile: "unchecked_unit", Action: "reload", Service: "mysql", Account: "vernimp"}
	if unit.ownFault(mysqlUnit) || !unit.own() {
		t.Fatalf("refused: %+v", unit)
	}
	for name, change := range map[string]func(*linuxUnit){
		"no account":      func(u *linuxUnit) { u.Account = "" },
		"another account": func(u *linuxUnit) { u.Account = "admin" },
		"restart":         func(u *linuxUnit) { u.Action = "restart" },
		"another service": func(u *linuxUnit) { u.Service = "gitlab" },
		"generic":         func(u *linuxUnit) { u.Profile = "generic_unit" },
	} {
		u := unit
		change(&u)
		if !u.ownFault(mysqlUnit) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The root service has a /tmp of its own, so a socket there is reached through
// the root directory of the server's process.
func TestLinuxMySQLSocketInTmp(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "vernimp-mysql")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "db.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m := linuxMySQL{root: "/"}
	path := m.place(os.Getpid(), socket)
	if want := "/proc/" + strconv.Itoa(os.Getpid()) + "/root" + socket; path != want {
		t.Fatalf("%s, want %s", path, want)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if pid, err := linuxPeerPID(conn); err != nil || pid != os.Getpid() || m.place(1, linuxMySQLSockets()[0]) != linuxMySQLSockets()[0] {
		t.Fatalf("peer %d, %v", pid, err)
	}
	if linuxservices.Lookup("mysql").Delivery.Local != linuxservices.LocalMySQL {
		t.Fatal("catalogue")
	}
}
