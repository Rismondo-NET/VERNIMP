package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/mysqldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const mysqlUnit = "mariadb.service"

// mysqlHost is a computer with one MariaDB: its configuration, its files, its
// socket and the agent.
type mysqlHost struct {
	t               *testing.T
	d               linuxDelivery
	server          *mysqldouble.Server
	binding         workerchan.Binding
	old, new, other *tls.Certificate
	journal         strings.Builder
	state           atomic.Value // of the unit of the server
}

func newMySQLHost(t *testing.T) *mysqlHost {
	t.Helper()
	s := newLinuxFileTest(t)
	// Linux limits the entire Unix socket path to 107 bytes. Keep the
	// socket and its configuration independent of the subtest name.
	root, err := os.MkdirTemp("", "db-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	h := &mysqlHost{t: t, binding: workerchan.Binding{Kind: linuxbinding.Unchecked, Params: map[string]string{
		"unit": mysqlUnit, "fullchain_path": "/certs/db.pem", "key_path": "/certs/db.key", "key_mode": "0600", "fullchain_mode": "0600",
		"fullchain_uid": strconv.Itoa(os.Getuid()), "fullchain_gid": strconv.Itoa(os.Getgid()), "key_uid": strconv.Itoa(os.Getuid()), "key_gid": strconv.Itoa(os.Getgid())}}}
	h.state.Store("active")

	for i, c := range []**tls.Certificate{&h.old, &h.new, &h.other} {
		var err error
		if *c, err = mysqldouble.Certificate("db.example.test", int64(i+1)); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"etc/mysql", "run"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	// The configuration names the socket alone. The paths came with SET PERSIST.
	if err := os.WriteFile(filepath.Join(root, "etc/mysql/my.cnf"), []byte("[mysqld]\nsocket=/run/db.sock\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.server = &mysqldouble.Server{Version: "11.8.2-MariaDB", Certificate: h.old, Users: []string{"vernimp"},
		Variables: map[string]string{"ssl_cert": "/certs/db.pem", "ssl_key": "/certs/db.key", "datadir": "/var/lib/mysql/",
			"ssl_ca": "", "ssl_crl": "", "ssl_capath": "", "ssl_crlpath": ""}}
	h.server.Reload = func(string) int { h.load(); return 0 }
	l, err := net.Listen("unix", filepath.Join(root, "run", "db.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.server.ServeAll(l))
	s.show = h.show
	s.mysql = linuxMySQL{root: root, peer: linuxPeerPID, parent: linuxParentPID, show: h.show}
	_, unit, err := (linuxServiceOptions{id: "mysql", unit: mysqlUnit, account: s.mysql.account}).grant(t.Context(), nil, func([]string) bool { return false })
	if err != nil || unit.Account != "vernimp" || !unit.mysql(mysqlUnit) {
		t.Fatalf("grant %+v, %v", unit, err)
	}
	unit.UID, unit.GID = os.Getuid(), os.Getgid()
	s.units = map[string]linuxUnit{mysqlUnit: unit}
	s.clock = clock.NewFake(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	s.log = linuxDatabaseLogger(func(msg string) { h.journal.WriteString(msg + "\n") })
	key, err := vault.New(1, bytes.Repeat([]byte{7}, vault.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	h.d = linuxDelivery{clock: s.clock, units: s.units, files: s, vault: key}
	h.write(h.old)
	h.store(h.new)
	return h
}

func (h *mysqlHost) show(_ context.Context, args []string) ([]byte, error) {
	if args[2] == "list-units" {
		return []byte(mysqlUnit + " loaded active running db\n"), nil
	}

	return []byte("MainPID=" + strconv.Itoa(os.Getpid()) + "\nId=" + mysqlUnit + "\nActiveState=" + h.state.Load().(string) + "\n"), nil
}

func mysqlPEM(c *tls.Certificate) []byte { return pki.EncodeCertificatesPEM(c.Leaf) }

func (h *mysqlHost) key(c *tls.Certificate) []byte {
	secret, err := pki.MarshalPKCS8(c.PrivateKey.(crypto.Signer))
	if err != nil {
		h.t.Fatal(err)
	}
	return secret.Reveal()
}

func (h *mysqlHost) file(name string) string {
	return filepath.Join(h.d.files.scope.root, "certs", name)
}

// write puts a pair in place, as another installer would.
func (h *mysqlHost) write(c *tls.Certificate) {
	for name, data := range map[string][]byte{"db.pem": mysqlPEM(c), "db.key": h.key(c)} {
		if err := os.WriteFile(h.file(name), data, 0600); err != nil {
			h.t.Error(err)
		}
	}
}

// store is the import before a delivery.
func (h *mysqlHost) store(c *tls.Certificate) {
	material, err := json.Marshal(linuxImported{PEM: mysqlPEM(c), Key: h.key(c)})
	if err != nil {
		h.t.Fatal(err)
	}
	fp := pki.Fingerprint(c.Leaf)
	sealed, err := h.d.vault.Seal(fp, linuxCachePurpose, vault.NewSecret(material))
	if err != nil {
		h.t.Fatal(err)
	}
	if err := linuxWriteJSON(h.d.cachePath(fp), sealed); err != nil {
		h.t.Fatal(err)
	}
}

// onDisk is the pair in the files, or nil if they do not fit together.
func (h *mysqlHost) onDisk() *tls.Certificate {
	cert, _ := os.ReadFile(h.file("db.pem"))
	key, _ := os.ReadFile(h.file("db.key"))
	for _, c := range []*tls.Certificate{h.old, h.new, h.other} {
		if h.binding.Params["combined_path"] != "" {
			if bytes.Equal(cert, append(mysqlPEM(c), h.key(c)...)) {
				return c
			}
			continue
		}
		if bytes.Equal(cert, mysqlPEM(c)) && bytes.Equal(key, h.key(c)) {
			return c
		}
	}
	return nil
}

// load is what the statement does in a server that works.
func (h *mysqlHost) load() {
	c := h.onDisk()
	h.server.Set(func(s *mysqldouble.Server) { s.Certificate = c })
}

func (h *mysqlHost) reload(do func() int) {
	h.server.Set(func(s *mysqldouble.Server) { s.Reload = func(string) int { return do() } })
}

func (h *mysqlHost) presented() (c *tls.Certificate) {
	h.server.Set(func(s *mysqldouble.Server) { c = s.Certificate })
	return c
}

func mysqlPrint(c *tls.Certificate) string {
	if c == nil {
		return ""
	}
	return pki.Fingerprint(c.Leaf)
}

func (h *mysqlHost) bind(previous, next *tls.Certificate) error {
	before := mysqlPrint(previous)
	return h.d.bind(h.t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &h.binding, Fingerprint: mysqlPrint(next), Previous: &before}, nil)
}

// selects is what the agent reports as selected.
func (h *mysqlHost) selects(want *tls.Certificate, wantErr error) {
	h.t.Helper()
	got, err := h.d.selected(h.t.Context(), h.binding, nil)
	if !errors.Is(err, wantErr) || linuxFingerprint(got) != mysqlPrint(want) {
		h.t.Errorf("selected %q, %v; want %q, %v", linuxFingerprint(got), err, mysqlPrint(want), wantErr)
	}
}

func (h *mysqlHost) loads() (n int) {
	for _, s := range h.server.Ran() {
		if strings.Contains(s, "FLUSH") || strings.Contains(s, "ALTER") {
			n++
		}
	}
	return n
}

// check compares what the computer has after a delivery.
func (h *mysqlHost) check(err, want error, disk, presented *tls.Certificate, journal string, statements int) {
	h.t.Helper()
	if !errors.Is(err, want) || want == nil && err != nil {
		h.t.Errorf("got %v, want %v\n%s", err, want, h.journal.String())
	}
	if h.onDisk() != disk {
		h.t.Error("wrong files on the disk")
	}
	if h.presented() != presented {
		h.t.Error("the server presents another certificate")
	}
	if h.loads() != statements || !strings.Contains(h.journal.String(), journal) {
		h.t.Errorf("%d statements, want %d; journal:\n%s", h.loads(), statements, h.journal.String())
	}
	if strings.Contains(h.journal.String(), mysqldouble.Diagnostic) {
		h.t.Errorf("the text of the server is in the journal:\n%s", h.journal.String())
	}
	if raw, _ := os.ReadFile(h.d.files.pending()); want != nil && (errors.Is(want, errDatabasePending) || errors.Is(want, errDatabaseAttention)) && !strings.Contains(string(raw), `"phase":"database-`) {
		h.t.Errorf("an agent from before this would act on the record %.200s", raw)
	}
	if _, pending := os.Stat(h.d.files.pending()); (pending == nil) != (errors.Is(want, errDatabasePending) || errors.Is(want, errDatabaseAttention) || errors.Is(want, errLinuxUnknown)) {
		h.t.Errorf("pending: %v", pending)
	}
}

func (h *mysqlHost) poll() error {
	h.t.Helper()
	h.d.files.clock.(*clock.Fake).Advance(2 * retryCeiling)
	return h.d.files.pollFiles(h.t.Context())
}

// The whole delivery on the computer: files, statement, proof on the
// socket, and the way back.
func TestLinuxMySQLDelivery(t *testing.T) {
	t.Parallel()
	if linuxFailure(errDatabasePending, "") != workerchan.DatabaseUnconfirmed {
		t.Fatal("the server must recognize a delivery that a later poll can confirm")
	}
	t.Run("loaded and rolled back", func(t *testing.T) {
		h := newMySQLHost(t)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
		h.selects(h.new, nil)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1) // asked again
		h.check(h.bind(h.new, h.old), nil, h.old, h.old, "", 2)
		h.selects(h.old, nil)
	})
	t.Run("rollback is not taken", func(t *testing.T) { // proven against the restored files
		h := newMySQLHost(t)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
		h.reload(func() int { return 0 })
		h.check(h.bind(h.new, h.old), errDatabasePending, h.old, h.new, "code 21", 2)
	})
	t.Run("sign-in", func(t *testing.T) { // taken away after the permission
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) { s.Users = nil })
		h.check(h.bind(h.old, h.new), errLinuxNotSeen, h.old, h.old, "", 0)
	})
	t.Run("other files", func(t *testing.T) {
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) { s.Variables["ssl_cert"] = "/var/lib/mysql/other.pem" })
		h.check(h.bind(h.old, h.new), errLinuxNotSeen, h.old, h.old, "", 0)
	})
	t.Run("stopped", func(t *testing.T) {
		h := newMySQLHost(t)
		h.state.Store("inactive")
		h.selects(nil, errLinuxNotSeen)
		h.check(h.bind(h.old, h.new), errLinuxNotSeen, h.old, h.old, "", 0)
	})
	t.Run("not its socket", func(t *testing.T) { // another server answers there
		h := newMySQLHost(t)
		h.d.files.mysql.peer = func(net.Conn) (int, error) { return 1, nil }
		h.d.files.mysql.parent = func(int) int { return 0 }
		h.check(h.bind(h.old, h.new), errLinuxNotSeen, h.old, h.old, "", 0)
	})
	t.Run("refused", func(t *testing.T) { // no second statement, also not for the way back
		h := newMySQLHost(t)
		h.reload(func() int { return 2026 })
		h.check(h.bind(h.old, h.new), errLinuxActivation, h.old, h.old, "refused FLUSH LOCAL SSL with error 2026. Its error log has the reason. Often the server cannot read the key.", 1)
		h.selects(h.old, nil)
	})
	t.Run("not taken", func(t *testing.T) { // accepted, but the old one is presented
		h := newMySQLHost(t)
		h.reload(func() int { return 0 })
		h.check(h.bind(h.old, h.new), errDatabasePending, h.new, h.old, "code 21", 1)
	})
	t.Run("a third one", func(t *testing.T) { // neither the old nor the new one
		h := newMySQLHost(t)
		h.reload(func() int {
			h.server.Set(func(s *mysqldouble.Server) { s.Certificate = h.other })
			return 0
		})
		h.check(h.bind(h.old, h.new), errDatabasePending, h.new, h.other, "", 1)
	})
}

// transaction is a delivery of new, as the agent writes it down.
func (h *mysqlHost) transaction() linuxTransaction {
	raw, _ := json.Marshal(h.binding)
	return linuxTransaction{Binding: string(raw), From: mysqlPrint(h.old), To: mysqlPrint(h.new), Unit: mysqlUnit, Phase: linuxDatabasePending, Changes: []linuxChange{
		{Path: "/certs/db.pem", Before: linuxTestSnapshot(string(mysqlPEM(h.old))), After: linuxTestSnapshot(string(mysqlPEM(h.new)))},
		{Path: "/certs/db.key", Before: linuxTestSnapshot(string(h.key(h.old))), After: linuxTestSnapshot(string(h.key(h.new)))}}}
}

func TestLinuxMySQLSavedPair(t *testing.T) {
	t.Parallel()
	for _, problem := range []string{"missing saved key", "wrong saved key", "wrong delivered key", "wrong fingerprint"} {
		t.Run(problem, func(t *testing.T) {
			h := newMySQLHost(t)
			tx := h.transaction()
			switch problem {
			case "missing saved key":
				tx.Changes[1].Before = linuxSnapshot{}
			case "wrong saved key":
				tx.Changes[1].Before = tx.Changes[1].After
			case "wrong delivered key":
				tx.Changes[1].After = tx.Changes[1].Before
			case "wrong fingerprint":
				tx.To = mysqlPrint(h.other)
			}
			err := h.d.files.apply(t.Context(), tx, mysqlUnit, h.d.units[mysqlUnit])
			h.check(err, errLinuxNotSeen, h.old, h.old, "", 0)
		})
	}
}

// Another program changes the files while the server loads them. What a
// delivery proves comes from its own record and not from these files.
func TestLinuxMySQLFilesChangedMeanwhile(t *testing.T) {
	t.Parallel()
	t.Run("the server keeps the old one", func(t *testing.T) {
		h := newMySQLHost(t)
		h.reload(func() int { h.write(h.old); return 0 })
		h.check(h.bind(h.old, h.new), errDatabasePending, h.old, h.old, "code 21", 1)
	})
	t.Run("the server took the new one", func(t *testing.T) {
		h := newMySQLHost(t)
		h.reload(func() int { h.load(); h.write(h.other); return 0 })
		h.check(h.bind(h.old, h.new), errDatabaseAttention, h.other, h.new, "", 1)
	})
}

// The files can hold a certificate that the server never loaded, from a
// delivery of files alone or from another installer.
func TestLinuxMySQLFilesThatWereNotLoaded(t *testing.T) {
	t.Parallel()
	t.Run("the wanted one", func(t *testing.T) {
		h := newMySQLHost(t)
		h.write(h.new)
		h.selects(nil, nil)
		h.check(h.bind(nil, h.new), nil, h.new, h.new, "", 1)
		h.selects(h.new, nil)
	})
	t.Run("another one", func(t *testing.T) {
		h := newMySQLHost(t)
		h.write(h.other)
		h.selects(nil, nil)
		h.check(h.bind(h.old, h.new), errLinuxDrift, h.other, h.old, "", 0) // planned before that
		h.check(h.bind(nil, h.new), nil, h.new, h.new, "", 1)
		// Nothing was selected before, so there is nothing to go back to.
		h.check(h.bind(h.new, nil), errLinuxDrift, h.new, h.new, "", 1)
	})
	t.Run("delivered, then lost by the server", func(t *testing.T) {
		h := newMySQLHost(t)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
		h.server.Set(func(s *mysqldouble.Server) { s.Certificate = h.old })
		h.selects(nil, nil)
		h.reload(func() int { return 2026 })
		h.check(h.bind(nil, h.new), errLinuxActivation, h.new, h.old, "", 2)
		if err := h.d.files.reported(h.transaction().Binding); err != nil {
			t.Fatal(err)
		}
		h.reload(func() int { h.load(); return 0 })
		h.check(h.bind(nil, h.new), nil, h.new, h.new, "", 3)
		h.check(h.bind(h.new, h.old), nil, h.old, h.old, "", 4) // still the way back of the first delivery
	})
	t.Run("files alone", func(t *testing.T) { // nobody asks the server
		h := newMySQLHost(t)
		h.write(h.new)
		h.state.Store("inactive")
		delete(h.binding.Params, "unit")
		h.binding.Kind = linuxbinding.PEM
		h.selects(h.new, nil)
	})
}

// A permission for these services is complete, or it has no effect and the
// agent says so. Nothing else changes for other units.
func TestLinuxMySQLGrantIsCompleteOrNamed(t *testing.T) {
	t.Parallel()
	const good = `{"profile":"unchecked_unit","action":"reload","test":["/usr/bin/true"],"service":"mysql","account":"vernimp","uid":101}`
	read := func(own, units string) linuxConfig {
		t.Helper()
		var c linuxConfig
		if err := json.Unmarshal([]byte(`{"server":"https://vernimp.example.test","hostname":"host.example.test","paths":[],"units":{`+units+`},"own_units":{`+own+`}}`), &c); err != nil {
			t.Fatal(err)
		}
		if err := c.validate(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, entry := range map[string]string{
		"own test, no account": `{"profile":"unchecked_unit","action":"reload","test":["/usr/bin/true"]}`,
		"earlier restart":      `{"profile":"unchecked_unit","action":"restart","test":["/usr/bin/true"]}`,
		"account missing":      strings.Replace(good, `,"account":"vernimp"`, "", 1),
		"unknown file reader":  strings.Replace(good, `,"uid":101`, "", 1),
		"another account":      strings.Replace(good, "vernimp", "admin", 1),
		"another service":      strings.Replace(good, `"mysql"`, `"gitlab"`, 1),
		"from a later version": strings.Replace(good, `"account"`, `"added":1,"account"`, 1),
	} {
		c := read(`"mariadb.service":`+entry+`,"openvpn-server@a.service":{"profile":"unchecked_unit","action":"restart","test":["/usr/bin/true"]}`,
			`"nginx.service":{"profile":"nginx","action":"reload"}`)
		if _, ok := c.Units[mysqlUnit]; ok || len(c.Units) != 2 || !slices.Equal(c.allowAgain(), []string{mysqlUnit}) {
			t.Errorf("%s: units %v, again %v", name, c.Units, c.allowAgain())
		}
		// Another change to the file does not lose it.
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var again linuxConfig
		if err := json.Unmarshal(raw, &again); err != nil || !slices.Equal(again.allowAgain(), []string{mysqlUnit}) || len(again.Units) != 2 {
			t.Errorf("%s: after a change %s, %v", name, raw, err)
		}
	}
	c := read(`"mariadb.service":`+good, "")
	if len(c.allowAgain()) != 0 || !c.Units[mysqlUnit].mysql(mysqlUnit) || c.databaseAccounts()[mysqlUnit] != "vernimp" {
		t.Errorf("complete grant: %+v", c)
	}
	// Permissions that do not claim to load anything stay as they are.
	if c = read("", `"mariadb.service":{"profile":"generic_unit","action":"restart","test":["/usr/bin/true"]}`); len(c.Units) != 1 || len(c.allowAgain()) != 0 {
		t.Errorf("general profile: %+v", c)
	}
	c.Units[mysqlUnit] = linuxUnit{Profile: linuxbinding.Unchecked, Action: "reload", Test: []string{"/usr/bin/true"}}
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "allow --service mysql --unit mariadb.service") {
		t.Errorf("an incomplete grant was accepted: %v", err)
	}
	conflict := linuxUnitConflict(mysqlUnit, linuxUnit{Account: "root"}, linuxUnit{Account: "vernimp"}).Error()
	if !strings.Contains(conflict, "lose database account root (would become vernimp).") {
		t.Error(conflict)
	}
	var out strings.Builder
	d := linuxDelivery{left: map[string]json.RawMessage{mysqlUnit: nil}, files: linuxFiles{scope: linuxScope{root: t.TempDir()}, show: func(context.Context, []string) ([]byte, error) { return nil, nil }}}
	if err := linuxServicesCommand(t.Context(), d, nil, &out); err != nil || !strings.Contains(out.String(), "The permission for mariadb.service has no effect") {
		t.Errorf("%s, %v", out.String(), err)
	}
	// The inspection does not call an incomplete one ready either.
	f := linuxservices.Found{Service: linuxservices.Lookup("mysql"), Unit: mysqlUnit}
	use := linuxservices.Use{Cert: "/certs/db.pem", Key: "/certs/db.key", Layout: "separate", State: linuxservices.StateRead}
	d.units = c.Units
	if _, blockers := d.serviceBlockers(f, use); !slices.Contains(blockers, "unit_not_allowed") {
		t.Errorf("blockers %v", blockers)
	}
}

// A permission without effect survives other changes to the settings and goes
// when an administrator removes it.
func TestLinuxMySQLGrantWithoutEffectIsKeptUntilRemoved(t *testing.T) {
	t.Parallel()
	r := newReleaseTest(t)
	config, err := r.h.config()
	if err != nil {
		t.Fatal(err)
	}
	config.left = map[string]json.RawMessage{mysqlUnit: json.RawMessage(`{"profile":"unchecked_unit","action":"restart","test":["/usr/bin/true"]}`)}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.h.paths.config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		args []string
		left int
	}{{[]string{"--service-inspection", "off"}, 1}, {[]string{"--unit", mysqlUnit, "--remove"}, 0}} {
		if err := r.h.allow(t.Context(), r.c, step.args, io.Discard); err != nil {
			t.Fatal(err)
		}
		if config, err := r.h.config(); err != nil || len(config.allowAgain()) != step.left {
			t.Errorf("%q: %v, %v", step.args, config.allowAgain(), err)
		}
	}
}

// The services of the agent have a /tmp of their own, so a socket there gets a
// clear answer.
func TestLinuxMySQLSocketPath(t *testing.T) {
	t.Parallel()
	t.Run("a long test name must not push the local socket past the Linux path length limit even when TMPDIR also has a long name", func(t *testing.T) {
		h := newMySQLHost(t)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
	})
}

func TestLinuxMySQLSocketInTmp(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	if err := os.WriteFile(filepath.Join(h.d.files.mysql.root, "etc/mysql/my.cnf"), []byte("[mysqld]\nsocket=/tmp/mysql.sock\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := h.d.files.mysql.account(t.Context(), mysqlUnit, "vernimp"); err == nil || !strings.Contains(err.Error(), "/tmp/mysql.sock is in a directory for temporary files") {
		t.Fatal(err)
	}
}

func TestLinuxMySQLProof(t *testing.T) {
	t.Parallel()
	for _, problem := range []string{"changed settings", "missing key", "wrong key", "missing certificate"} {
		t.Run(problem, func(t *testing.T) {
			h := newMySQLHost(t)
			h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
			var disk *tls.Certificate
			var err error
			switch problem {
			case "changed settings":
				h.variable("ssl_cert", "/srv/other.pem")
				disk = h.new
			case "missing key":
				err = os.Remove(h.file("db.key"))
			case "missing certificate":
				err = os.Remove(h.file("db.pem"))
			case "wrong key":
				err = os.WriteFile(h.file("db.key"), h.key(h.old), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			h.selects(nil, errLinuxNotSeen)
			h.check(h.bind(h.old, h.new), errLinuxNotSeen, disk, h.new, "", 1)
		})
	}
	t.Run("key disappears during live check", func(t *testing.T) {
		h := newMySQLHost(t)
		show := h.d.files.mysql.show
		h.d.files.mysql.show = func(ctx context.Context, args []string) ([]byte, error) {
			if args[2] == "list-units" {
				h.d.files.mysql.show = show
				if err := os.Remove(h.file("db.key")); err != nil {
					t.Fatal(err)
				}
			}
			return show(ctx, args)
		}
		h.check(h.bind(h.old, h.new), errLinuxNotSeen, nil, h.old, "", 0)
	})
}
