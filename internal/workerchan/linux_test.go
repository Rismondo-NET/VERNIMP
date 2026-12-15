package workerchan

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestLinuxPollAuditsReceiptPruningAndQuarantineOnce(t *testing.T) {
	t.Parallel()
	c, _, peer := newTestChannel(t)
	ctx := t.Context()
	binding := Binding{Kind: linuxbinding.PEM, Params: map[string]string{"certificate_path": "/etc/web-tls/current.pem"}}
	params, err := json.Marshal(binding.Params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms)
		VALUES('bnd_test','cn_test','con_test','crt_test',?,?,0)`, binding.Kind, string(params)); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256(raw)
	existing := hex.EncodeToString(key[:])
	removed := strings.Repeat("b", 64)
	poll := AgentPoll{Linux: &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{}},
		LinuxReceiptKeys: []string{existing, removed, removed}, LinuxReceiptQuarantined: true}
	for range 2 {
		result, err := c.PollBinary(ctx, peer, "1.2.3", "", poll)
		if err != nil || !slices.Equal(result.LinuxRemovedReceipts, []string{removed}) {
			t.Fatalf("incorrect pruning instruction: %v, %v", result.LinuxRemovedReceipts, err)
		}
	}
	var instructions, openings, occurrences int
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='worker.linux_receipt_prune_instructed'
		AND object_type='worker_host' AND object_id=? AND json_extract(detail,'$.receipt_key')=?`, peer.id, removed).Scan(&instructions); err != nil || instructions != 2 {
		t.Fatalf("pruning audit events: %d, %v", instructions, err)
	}
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='alert.opened'
		AND object_type='worker_host' AND object_id=? AND json_extract(detail,'$.condition')=?`, peer.id, LinuxReceiptQuarantined).Scan(&openings); err != nil || openings != 1 {
		t.Fatalf("quarantine alert openings: %d, %v", openings, err)
	}
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT occurrences FROM alerts WHERE object_type='worker_host' AND object_id=? AND condition=?`,
		peer.id, LinuxReceiptQuarantined).Scan(&occurrences); err != nil || occurrences != 1 {
		t.Fatalf("quarantine alert occurrences: %d, %v", occurrences, err)
	}
}

func TestWorkerRefusesOtherPlatformBindings(t *testing.T) {
	t.Parallel()
	linux := identity{Host: Host{Linux: &linuxbinding.HostScope{Arch: "amd64"}}}
	windows := identity{}
	for _, probe := range []struct {
		host    identity
		foreign Binding
	}{
		{linux, Binding{Kind: "rdgw"}}, {windows, Binding{Kind: linuxbinding.PEM}},
	} {
		for _, op := range []Operation{{Kind: ReadBinding, Binding: &probe.foreign}, {Kind: Inventory, Bindings: []Binding{probe.foreign}}} {
			if probe.host.acceptsBindings(op) {
				t.Fatalf("admitted %s to the wrong host platform", probe.foreign.Kind)
			}
		}
	}
}

func TestPKCS12PasswordOnlyOpensForTheOwningLinuxHost(t *testing.T) {
	t.Parallel()
	c, _, p := newTestChannel(t)
	scope := &linuxbinding.HostScope{Arch: "arm64", Paths: []string{"/etc/tls"}, Units: []string{"app.service"}, PKCS12Units: []string{"app.service"}}
	if _, err := c.PollBinary(t.Context(), p, "1.2.3", "", AgentPoll{Linux: scope}); err != nil {
		t.Fatal(err)
	}
	password := vault.SecretString("generated-for-this-fixture")
	defer password.Zero()
	ref, err := c.StoreLinuxPassword(t.Context(), "admin", p.id, password)
	if err != nil {
		t.Fatal(err)
	}
	o := Operation{Kind: ReadBinding, Binding: &Binding{Kind: linuxbinding.PFX, Params: map[string]string{"pkcs12_path": "/etc/tls/a.p12", "password_secret_id": ref}}}
	for _, kind := range []string{linuxbinding.PFX, linuxbinding.PFXUnit} {
		o.Binding.Kind = kind
		if kind == linuxbinding.PFXUnit {
			o.Binding.Params["unit"] = "app.service"
		}
		if err := c.DB.Tx(t.Context(), func(tx *sql.Tx) error {
			owner := identity{Host: Host{ID: p.id, Linux: scope}}
			other := identity{Host: Host{ID: "wrk_other", Linux: scope}}
			value := c.linuxBindingPasswords(t.Context(), tx, owner, o)[ref]
			defer value.Zero()
			if string(value.Reveal()) != string(password.Reveal()) {
				t.Error("owning host's lease did not get its password")
			}
			if got := c.linuxBindingPasswords(t.Context(), tx, other, o); len(got) != 0 {
				t.Error("another host received the password")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenClawOperationsRequireCurrentServiceAndBothPaths(t *testing.T) {
	t.Parallel()
	b := Binding{Kind: linuxbinding.OpenClaw, Params: map[string]string{
		"unit": "gateway.service", "fullchain_path": "/etc/tls/gateway.pem", "key_path": "/etc/keys/gateway.key",
	}}
	scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/tls", "/etc/keys"}, Units: []string{"gateway.service"}}
	host := identity{Host: Host{Linux: scope}}
	for _, op := range []Operation{{Kind: Bind, Binding: &b}, {Kind: ReadBinding, Binding: &b}, {Kind: Inventory, Bindings: []Binding{b}}} {
		scope.OpenClawUnits = scope.Units
		if !host.acceptsBindings(op) || (identity{}).acceptsBindings(op) {
			t.Fatalf("incorrect %s admission", op.Kind)
		}
		scope.Paths = scope.Paths[:1]
		if host.acceptsBindings(op) {
			t.Fatalf("accepted %s without a key path", op.Kind)
		}
		scope.Paths = scope.Paths[:2]
		scope.OpenClawUnits = nil
		if host.acceptsBindings(op) {
			t.Fatalf("accepted %s after local removal", op.Kind)
		}
	}
}

func TestPKCS12UnitRequiresExplicitHostAdvertisement(t *testing.T) {
	t.Parallel()
	b := Binding{Kind: linuxbinding.PFXUnit, Params: map[string]string{
		"unit": "app.service", "pkcs12_path": "/etc/tls/app.p12", "password_secret_id": "sec_app",
	}}
	scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/tls"}, Units: []string{"app.service", "other.service"}}
	for _, op := range []Operation{{Kind: ReadBinding, Binding: &b}, {Kind: Bind, Binding: &b}, {Kind: Inventory, Bindings: []Binding{b}}} {
		host := identity{Host: Host{Linux: scope}}
		for _, grant := range []string{"", "other.service", "app.service", ""} {
			scope.PKCS12Units = nil
			if grant != "" {
				scope.PKCS12Units = []string{grant}
			}
			if host.acceptsBindings(op) != (grant == "app.service") || (identity{}).acceptsBindings(op) {
				t.Fatalf("incorrect %s admission for grant %q", op.Kind, grant)
			}
		}
	}
}

func TestPKCS12ImportRechecksEveryPlannedGrant(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"before lease", "before download"} {
		t.Run(step, func(t *testing.T) {
			ctx := t.Context()
			c, clk, peer := newTestChannel(t)
			c.Approvals = &approval.Service{DB: c.DB, Clock: clk, Audit: c.Audit}
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/tls"}, Units: []string{"a.service", "b.service"}}
			scope.PKCS12Units = scope.Units
			poll := func() Lease {
				t.Helper()
				lease, err := c.PollBinary(ctx, peer, "1.2.3", "", AgentPoll{Linux: scope})
				check(err)
				return lease
			}
			poll()
			db := c.DB.SQL()
			_, err := db.ExecContext(ctx, "UPDATE versions SET not_after_ms=?,fingerprint=? WHERE id='ver_test'", store.Ms(clk.Now().Add(time.Hour)), peer.fingerprint)
			check(err)
			for _, id := range []string{"a", "b"} {
				b := Binding{Kind: linuxbinding.PFXUnit, Params: map[string]string{
					"unit": id + ".service", "pkcs12_path": "/tls/" + id + ".p12", "password_secret_id": "sec_app",
				}}
				check(store.CreateBinding(ctx, db, store.Binding{ID: id, ConsumerID: "cn_test", ConnectionProfileID: "con_test",
					CertificateID: "crt_test", Kind: b.Kind, Params: b.Params, Created: clk.Now()}))
				check(store.CreateDeploymentBinding(ctx, db, store.DeploymentBinding{DeploymentID: "dep_test", Key: bindingKey(b),
					BindingID: id, Kind: b.Kind, Params: b.Params}))
			}
			// ImportPFX has only a fingerprint. Its authority comes from all
			// saved places, including one withdrawn after planning.
			raw, err := json.Marshal(Operation{Kind: ImportPFX, Fingerprint: peer.fingerprint})
			check(err)
			_, err = db.ExecContext(ctx, `INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms)
				VALUES('op_test','key','wrk_test','job_test','dep_test','offered',?,?)`, string(raw), store.Ms(clk.Now()))
			check(err)
			if step == "before lease" {
				scope.PKCS12Units = scope.Units[:1]
			}
			lease := poll()
			defer lease.Password.Zero()
			defer lease.ArtifactToken.Zero()
			if step == "before lease" {
				if lease.ID != "" || len(lease.ArtifactToken.Reveal()) != 0 {
					t.Fatal("leased import after a service grant was withdrawn")
				}
				return
			}
			if lease.ID != "op_test" || len(lease.ArtifactToken.Reveal()) == 0 {
				t.Fatal("valid service grants did not allow the planned import")
			}
			scope.PKCS12Units = scope.Units[:1]
			poll()
			if data, err := c.Artifact(ctx, peer, lease.ID, lease.Lease, lease.ArtifactToken); len(data) != 0 || !errors.Is(err, ErrConflict) {
				t.Fatalf("artifact authorization after withdrawal: %v", err)
			}
		})
	}
}
