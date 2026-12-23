package workerchan

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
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

func TestLinuxProbeOptionPreservesInspectionAndReceipt(t *testing.T) {
	t.Parallel()
	c, clk, peer := newTestChannel(t)
	ctx := t.Context()
	scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/tls"}, Units: []string{"postfix.service"}}
	saved := Binding{Kind: linuxbinding.Generic, Params: map[string]string{
		"unit": "postfix.service", "fullchain_path": "/tls/mail.pem", "key_path": "/tls/mail.key",
		linuxbinding.ProbeOption: linuxbinding.SMTPStartTLS,
	}}
	raw, err := json.Marshal(saved.Params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms)
		VALUES('bnd_mail','cn_test','con_test','crt_test',?,?,0)`, saved.Kind, string(raw)); err != nil {
		t.Fatal(err)
	}
	wire := Binding{Kind: saved.Kind, Params: map[string]string{
		"unit": "postfix.service", "fullchain_path": "/tls/mail.pem", "key_path": "/tls/mail.key",
	}}
	if saved.Validate() == nil || bindingKey(saved) == bindingKey(wire) || bindingKey(saved.AgentSelection()) != bindingKey(wire) {
		t.Fatal("only the projected selector should match the agent protocol")
	}
	op := Operation{Kind: Inventory, Bindings: []Binding{wire}}
	report, err := json.Marshal(InventoryResult{Certificates: []Installed{}, Bindings: []Selection{{Binding: saved}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resultFor(op, Report{Status: "ok", Result: report}); err == nil {
		t.Fatal("agent cannot add a server option to a reported selector")
	}
	raw, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256(raw)
	result, err := c.PollBinary(ctx, peer, "1.2.3", "", AgentPoll{Linux: scope, LinuxReceiptKeys: []string{hex.EncodeToString(key[:])}})
	if err != nil || len(result.LinuxRemovedReceipts) != 0 {
		t.Fatalf("active receipt would be lost: %v, %v", result.LinuxRemovedReceipts, err)
	}
	eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	j, _, err := c.SubmitInspection(ctx, eng, peer.id, "admin", "mail")
	if err != nil {
		t.Fatal(err)
	}
	var bindings []Binding
	if err := json.Unmarshal([]byte(j.Params["bindings"]), &bindings); err != nil || len(bindings) != 1 ||
		bindings[0].Validate() != nil || bindingKey(bindings[0]) != bindingKey(wire) {
		t.Fatal("inspection must use only agent fields")
	}
}

func TestLinuxProbeOptionRechecksGrantAtBindLease(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"allowed", "withdrawn", "changed plan"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			c, clk, peer := newTestChannel(t)
			c.Approvals = &approval.Service{DB: c.DB, Clock: clk, Audit: c.Audit}
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			db := c.DB.SQL()
			_, err := db.ExecContext(ctx, "UPDATE versions SET not_after_ms=?,fingerprint=? WHERE id='ver_test'", store.Ms(clk.Now().Add(time.Hour)), peer.fingerprint)
			check(err)
			saved := Binding{Kind: linuxbinding.Generic, Params: map[string]string{
				"unit": "postfix.service", "fullchain_path": "/tls/mail.pem", "key_path": "/tls/mail.key",
				linuxbinding.ProbeOption: linuxbinding.SMTPStartTLS,
			}}
			check(store.CreateBinding(ctx, db, store.Binding{ID: "bnd_mail", ConsumerID: "cn_test", ConnectionProfileID: "con_test",
				CertificateID: "crt_test", Kind: saved.Kind, Params: saved.Params, Created: clk.Now()}))
			if mode == "changed plan" {
				saved.Params[linuxbinding.ProbeOption] = "tls"
			}
			check(store.CreateDeploymentBinding(ctx, db, store.DeploymentBinding{DeploymentID: "dep_test", Key: bindingKey(saved),
				BindingID: "bnd_mail", Kind: saved.Kind, Params: saved.Params}))
			wire := saved.AgentSelection()
			raw, err := json.Marshal(Operation{Kind: Bind, Binding: &wire, Previous: new(string), Fingerprint: peer.fingerprint})
			check(err)
			_, err = db.ExecContext(ctx, `INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms)
				VALUES('op_test','job_test/1/bind/mail','wrk_test','job_test','dep_test','offered',?,?)`, string(raw), store.Ms(clk.Now()))
			check(err)
			scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/tls"}, Units: []string{"postfix.service"}}
			if mode == "withdrawn" {
				scope.Units = []string{}
			}
			lease, err := c.PollBinary(ctx, peer, "1.2.3", "", AgentPoll{Linux: scope})
			check(err)
			if mode != "allowed" {
				if lease.ID != "" {
					t.Fatal("leased after scope or plan change")
				}
				return
			}
			if lease.ID != "op_test" || lease.Operation.Binding == nil || bindingKey(*lease.Operation.Binding) != bindingKey(wire) {
				t.Fatal("matching grant did not lease the original selector")
			}
			_, err = db.ExecContext(ctx, "UPDATE worker_operations SET state='unknown' WHERE id='op_test'")
			check(err)
			out, err := c.LastBind(ctx, "con_test", saved, peer.fingerprint, "job_test", 1, "bind")
			check(err)
			if !out.Lost || !out.Current {
				t.Fatal("unknown worker outcome was lost")
			}
		})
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

func TestUncheckedOperationsRequireTheCurrentGrant(t *testing.T) {
	t.Parallel()
	b := Binding{Kind: linuxbinding.Unchecked, Params: map[string]string{"unit": "vpn.service", "fullchain_path": "/etc/tls/vpn.pem", "key_path": "/etc/tls/vpn.key"}}
	scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/tls"}, Units: []string{"vpn.service"}}
	host := identity{Host: Host{Linux: scope}}
	for _, op := range []Operation{{Kind: Bind, Binding: &b}, {Kind: ReadBinding, Binding: &b}, {Kind: Inventory, Bindings: []Binding{b}}} {
		scope.UncheckedUnits = scope.Units
		if !host.acceptsBindings(op) || (identity{}).acceptsBindings(op) {
			t.Fatalf("incorrect %s admission", op.Kind)
		}
		scope.UncheckedUnits = nil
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
