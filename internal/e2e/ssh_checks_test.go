package e2e_test

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/sshfixture"
	"golang.org/x/crypto/ssh"
)

type sshCheck struct {
	*world
	c       *client
	l       net.Listener
	key     ssh.Signer
	in      map[string]any
	id, url string
}

func newSSHCheck(t *testing.T, bare bool) *sshCheck {
	w := newWorldWith(t, worldOptions{loopback: true})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	backupOK(t, err)
	t.Cleanup(func() { l.Close() })
	k := sshfixture.Signer(t)
	pin := string(ssh.MarshalAuthorizedKey(k.PublicKey()))
	if bare {
		pin = ssh.FingerprintSHA256(k.PublicKey())
	}
	in := map[string]any{"name": "Inventory", "host": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port, "username": "inventory", "hostKey": pin, "paths": []string{"/file.pem"}, "intervalSeconds": 3600}
	c := w.admin()
	h := c.must(201, "POST", sshURL, in)
	if h["lastJob"] != nil || h["lastJobState"] != nil || bare && h["hostKeyKind"] != nil || !bare && h["hostKeyKind"] != ssh.KeyAlgoED25519 {
		t.Fatal("unexpected initial state")
	}
	id := str(h["id"])
	return &sshCheck{w, c, l, k, in, id, sshURL + "/" + id}
}
func (s *sshCheck) host() map[string]any {
	return objects(s.c.must(200, "GET", sshURL, nil)["items"])[0]
}
func (s *sshCheck) file() map[string]any { return objects(s.host()["files"])[0] }
func (s *sshCheck) edit(field string, value any) map[string]any {
	s.in["revision"] = s.host()["revision"]
	s.in[field] = value
	return s.c.must(200, "PUT", s.url, s.in)
}
func (s *sshCheck) submit() string { return str(s.c.must(202, "POST", s.url+"/run", nil)["id"]) }
func (s *sshCheck) run(k ssh.Signer) {
	s.t.Helper()
	peer := sshfixture.Peer{T: s.t, Data: discoveryCertificate(s.t, s.clk.Now()).Certificate[0], MaxConnections: 1}
	done := make(chan struct{})
	go func() { defer close(done); peer.Serve(s.l, k) }()
	s.submit()
	s.drive()
	select {
	case <-done:
	case <-clock.Real().After(5 * time.Second):
		s.t.Fatal("no SSH connection")
	}
}
func (s *sshCheck) alert(condition string, want bool) {
	s.t.Helper()
	_, open, err := store.OpenAlertEvidence(s.ctx, s.app.DB.SQL(), "discovery_ssh_host", s.id, condition)
	if err != nil || open != want {
		s.t.Fatalf("%s open=%v, want %v (%v)", condition, open, want, err)
	}
}

func TestSSHCheckFailure(t *testing.T) {
	s := newSSHCheck(t, true)
	s.run(s.key)
	before := s.file()
	if before["outcome"] != "observed" || s.host()["hostKeyKind"] != ssh.KeyAlgoED25519 || s.host()["presented"] != nil {
		t.Fatal("pin not learned")
	}
	claim := s.c.must(400, "POST", discoveryAPI+"/sightings/"+str(before["sightingId"])+"/claim", map[string]any{})
	if !strings.Contains(str(claim["error"]), "SSH file") {
		t.Fatal("claim refusal missing", claim)
	}
	var sealed []byte
	backupOK(t, s.app.DB.SQL().QueryRow("SELECT ciphertext FROM secrets WHERE object_id=?", s.id).Scan(&sealed))
	defer clear(sealed)
	s.exec("UPDATE secrets SET ciphertext=x'00' WHERE object_id=?", s.id)
	s.clk.Advance(time.Hour)
	s.drive()
	s.c = s.admin()
	broken := s.host()
	if broken["lastJobState"] != "needs_attention" || broken["nextRun"] != nil || s.file()["stale"] != true || s.file()["outcome"] != "check_failed" || s.file()["sightingId"] != before["sightingId"] {
		t.Fatal("failed check did not park or keep stale sighting", s.jobs())
	}
	s.alert("ssh_check_failed", true)
	s.clk.Advance(6 * time.Hour)
	s.drive()
	s.c = s.admin()
	if s.host()["lastJob"] != broken["lastJob"] || s.count("SELECT count(*) FROM jobs WHERE subject_id=?", s.id) != 2 {
		t.Fatal("failed revision scheduled again")
	}
	s.exec("UPDATE secrets SET ciphertext=? WHERE object_id=?", sealed, s.id)
	s.run(s.key)
	if s.file()["outcome"] != "observed" || s.host()["nextRun"] == nil || s.host()["lastJobState"] != "succeeded" {
		t.Fatal("manual check did not resume schedule")
	}
	s.alert("ssh_check_failed", false)
	s.exec("UPDATE secrets SET ciphertext=x'00' WHERE object_id=?", s.id)
	s.submit()
	s.drive()
	if s.edit("name", "Edited")["nextRun"] == nil {
		t.Fatal("edit did not resume schedule")
	}
	// A paused host cannot run the check that would close the alert.
	s.alert("ssh_check_failed", true)
	s.edit("paused", true)
	s.alert("ssh_check_failed", false)
	s.edit("paused", false)
	// Neither does the alert follow the entry to another host.
	s.submit()
	s.drive()
	s.alert("ssh_check_failed", true)
	s.edit("host", "127.0.0.2")
	s.alert("ssh_check_failed", false)
}

func TestSSHAlertLifecycle(t *testing.T) {
	s := newSSHCheck(t, false)
	other := sshfixture.Signer(t)
	fp := ssh.FingerprintSHA256(other.PublicKey())
	const condition = "ssh_host_key_changed"
	check := func(want string) {
		t.Helper()
		if str(s.host()["presented"]) != want {
			t.Fatal("unexpected presented fingerprint")
		}
		s.alert(condition, want != "")
	}
	s.run(s.key)
	s.run(other)
	check(fp)
	s.edit("paused", true)
	check(fp)
	if msg := s.c.must(409, "POST", s.url+"/run", nil); !strings.Contains(str(msg["error"]), "paused") {
		t.Fatal(msg)
	}
	s.edit("paused", false)
	check(fp)
	s.run(s.key)
	check("")
	s.run(other)
	check(fp)
	s.l.Close()
	s.submit()
	s.drive()
	if s.file()["outcome"] != "unavailable" {
		t.Fatal("expected unavailable")
	}
	check(fp)
	h := s.edit("hostKey", fp)
	check("")
	if h["hostKeyKind"] != nil {
		t.Fatal("new fingerprint retained old kind")
	}
	rows, err := s.app.Audit.Rows(s.ctx, 0, 1000)
	backupOK(t, err)
	if !slices.ContainsFunc(rows, func(row audit.Row) bool {
		d := row.Detail
		return row.Action == "discovery.ssh.update" && d["name"] == "Inventory" && d["host"] == "127.0.0.1" && d["port"] != nil && d["oldFingerprint"] == ssh.FingerprintSHA256(s.key.PublicKey()) && d["newFingerprint"] == fp && store.JSONString(d["changedFields"]) == `["hostKey"]`
	}) {
		t.Fatal("pin change missing from audit")
	}
}

func TestSSHMoveAndDelete(t *testing.T) {
	for _, field := range []string{"host", "port", "delete"} {
		t.Run(field, func(t *testing.T) {
			s := newSSHCheck(t, false)
			s.run(s.key)
			s.run(sshfixture.Signer(t))
			s.alert("ssh_host_key_changed", true)
			if field == "delete" {
				job := s.submit()
				if h := s.host(); h["lastJob"] != job || h["lastJobState"] != "queued" {
					t.Fatal("queued job missing")
				}
				if msg := s.c.must(409, "POST", s.url+"/run", nil); !strings.Contains(str(msg["error"]), "active") {
					t.Fatal(msg)
				}
				s.c.must(204, "DELETE", s.url+"?revision=1", nil)
				if s.count("SELECT count(*) FROM jobs WHERE id=? AND state='cancelled'", job) != 1 {
					t.Fatal("queued job left behind")
				}
				s.in["revision"] = 1
				s.c.must(404, "PUT", s.url, s.in)
				rows, err := s.app.Audit.Rows(s.ctx, 0, 1000)
				backupOK(t, err)
				if !slices.ContainsFunc(rows, func(row audit.Row) bool {
					return row.Action == "discovery.ssh.delete" && row.Detail["name"] == "Inventory"
				}) {
					t.Fatal("missing name on delete")
				}
			} else {
				value := map[string]any{"host": "127.0.0.2", "port": 9}[field]
				h := s.edit(field, value)
				if h["presented"] != nil || s.file()["sightingId"] != nil || s.file()["checked"] != nil || s.file()["outcome"] != "pending" {
					t.Fatal("moved entry kept old evidence")
				}
			}
			s.alert("ssh_host_key_changed", false)
		})
	}
}

func TestSSHRevisionAndDeadline(t *testing.T) {
	s := newSSHCheck(t, false)
	s.edit("host", "inventory.example.test")
	var deadline time.Duration
	var edited bool
	s.app.Service.Discovery.Guard = &netguard.Guard{LoopbackForTests: true, Resolver: connectionEditResolver(func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		end, _ := ctx.Deadline()
		deadline = end.Sub(clock.Real().Now())
		h := s.host()
		if h["lastJobState"] != "running" {
			t.Error("running job missing")
		}
		s.c.must(409, "DELETE", s.url+"?revision=2", nil)
		s.edit("name", "Edited")
		edited = true
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})}
	s.run(s.key)
	if !edited || deadline < 28*time.Second || deadline > 30*time.Second {
		t.Fatalf("SSH deadline %v", deadline)
	}
	if s.count("SELECT count(*) FROM discovery_sightings WHERE source_id='ssh_files'") != 0 || s.file()["outcome"] != "pending" || s.host()["lastJobState"] != "needs_attention" || !strings.Contains(s.jobs(), "SSH host") {
		t.Fatal("old result survived edit", s.jobs())
	}
	s.alert("ssh_check_failed", false)
}

func TestSSHReviewAndQuarantine(t *testing.T) {
	s := newSSHCheck(t, false)
	uses, err := s.app.Service.NetworkUses(s.ctx)
	backupOK(t, err)
	if !slices.ContainsFunc(uses, func(u lifecycle.NetworkUse) bool {
		return u.Kind == lifecycle.UseSSHInventory && u.Name == "Inventory" && slices.Contains(u.Addresses, netip.MustParseAddr("127.0.0.1"))
	}) {
		t.Fatal("missing SSH network use")
	}
	backupOK(t, s.app.Audit.RaiseAlert(s.ctx, s.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"))
	s.c.must(409, "POST", s.url+"/run", nil)
	if s.count("SELECT count(*) FROM jobs WHERE subject_id=?", s.id) != 0 {
		t.Fatal("submitted during quarantine")
	}
}

func TestSSHValidation(t *testing.T) {
	s := newSSHCheck(t, false)
	for _, tc := range []struct {
		field string
		value any
		want  string
	}{
		{"name", " ", "name"}, {"host", "bad host", "host"}, {"username", "", "username"}, {"port", 0, "port"}, {"intervalSeconds", 1, "intervalSeconds"}, {"hostKey", "CANARY", "hostKey"},
		{"paths", []string{"/ok", "/bad.ppk", "next"}, "path 2: choose"}, {"paths", []string{"/ok", "/ok"}, "path 2 duplicates"}, {"paths", []string{"relative"}, "path 1: use an absolute"},
	} {
		old := s.in[tc.field]
		s.in[tc.field] = tc.value
		msg := str(s.c.must(400, "POST", sshURL, s.in)["error"])
		if !strings.Contains(msg, tc.want) || strings.Contains(msg, "CANARY") {
			t.Error(tc.field, msg)
		}
		s.in[tc.field] = old
	}
}
