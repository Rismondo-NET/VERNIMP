package serversettings

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A person confirms that the server opens for agents, devices or hosts without a
// code. Closing it again needs no confirmation.
func TestAChangeThatOpensTheServerIsConfirmed(t *testing.T) {
	b := newBench(t)
	for _, c := range []struct {
		key, from, to string
		confirm       bool
	}{
		{"worker_listen", `""`, `"10.0.0.5:9443"`, true},
		{"worker_listen", `"10.0.0.5:9443"`, `"10.0.0.6:9443"`, true},
		{"worker_listen", `"10.0.0.5:9443"`, `""`, false},
		{"est_listen", `""`, `"10.0.0.5:9444"`, true},
		{"est_listen", `"10.0.0.5:9444"`, `""`, false},
		{"disable_worker_adoption", `true`, `false`, true},
		{"disable_worker_adoption", `false`, `true`, false},
		{"disable_unassigned_worker_adoption", `true`, `false`, true},
		{"disable_unassigned_worker_adoption", `false`, `true`, false},
	} {
		b.start[c.key] = raw(c.from)
		b.boot()
		change := Change{Revision: b.row().Revision, Values: Values{c.key: raw(c.to)}}
		review, err := b.svc.Review(b.Context(), change)
		b.must(err)
		if review.Confirm != c.confirm {
			t.Errorf("%s from %s to %s: the review asks for a sign-in: %t", c.key, c.from, c.to, review.Confirm)
		}
		if err := b.svc.Save(b.Context(), change, b.admin); (err != nil) != c.confirm {
			t.Errorf("%s from %s to %s without a sign-in: %v", c.key, c.from, c.to, err)
		} else if err == nil {
			_, err = ApplyOrder(b.Context(), b.db, b.journal, b.clk.Now(), Order{Key: c.key, Actor: "cli:root"})
			b.must(err)
		}
	}
}

// The configuration file can hold an address with a password in it. Nobody who
// reads the console or the audit log may learn it.
func TestCredentialsInAnAddressAreNotShown(t *testing.T) {
	b := newBench(t)
	b.start["staging_directories"] = raw(`["https://robot:hunter2@ca.example.test/dir?token=hunter3#hunter4","https://plain.example.test/dir"]`)
	b.boot()
	view := mustJSON(func() View { v, err := b.svc.View(b.Context()); b.must(err); return v }())
	change := Change{Revision: b.row().Revision, Values: Values{"staging_directories": raw(`["https://plain.example.test/dir"]`)}}
	review, err := b.svc.Review(b.Context(), change)
	b.must(err)
	b.must(b.svc.Save(b.signedIn(), change, b.admin))
	var detail string
	b.must(b.db.SQL().QueryRowContext(b.Context(), `SELECT detail FROM audit_log WHERE action='server_settings.changed'`).Scan(&detail))
	for place, text := range map[string]string{"page": string(view), "review": string(mustJSON(review)), "audit log": detail} {
		for _, secret := range []string{"robot", "hunter"} {
			if strings.Contains(text, secret) {
				t.Errorf("the %s shows %q: %s", place, secret, text)
			}
		}
		if !strings.Contains(text, "https://ca.example.test/dir") || !strings.Contains(text, "hidden") {
			t.Errorf("the %s does not say that something is hidden: %s", place, text)
		}
	}
}

// Every setting of the console either says when a change allows more, or is
// one of the few that allow nothing. A new setting has to be put on one side.
func TestEverySettingSaysWhetherItAllowsMore(t *testing.T) {
	allowsNothing := map[string]bool{"allowed_hosts": true, "public_url": true, "tick_seconds": true}
	examples := map[string][2]string{
		"listen": {`"10.0.0.5:8443"`, `"192.0.2.5:8443"`}, "allow_public_listen": {`false`, `true`},
		"worker_listen": {`""`, `"10.0.0.5:1"`}, "est_listen": {`""`, `"10.0.0.5:1"`},
		"http_validation_listen": {`""`, `"10.0.0.5:80"`}, "tls_validation_listen": {`""`, `"10.0.0.5:443"`},
		"disable_worker_adoption": {`true`, `false`}, "disable_unassigned_worker_adoption": {`true`, `false`},
		"device_allow_cidrs": {`["10.0.0.0/24"]`, `["10.0.0.0/24","10.0.1.0/24"]`}, "staging_device_networks": {`null`, `["10.0.0.0/24"]`},
		"lab_networks": {`null`, `["10.0.0.0/24"]`}, "scan_allow_cidrs": {`["10.0.0.0/24"]`, `["10.0.0.0/8"]`},
		"staging_directories":      {`[]`, `null`},
		"private_acme_directories": {`{"https://ca.example.test/a":"10.0.0.1"}`, `{"https://ca.example.test/a":"10.0.0.2"}`},
		"issuing_ca_trust_anchors": {`{"production":["aa"]}`, `{"staging":["aa"]}`},
		"dns_resolvers":            {`null`, `["10.0.0.53:53"]`}, "acme_validation_resolvers": {`null`, `["10.0.0.53:53"]`},
		"dns_zone_servers":  {`{"example.test":["10.0.0.53:53"]}`, `{"example.test":["10.0.0.54:53"]}`},
		"staging_zones":     {`["a.example.test"]`, `["example.test"]`},
		"request_policy":    {`{"disabled":false,"preauthorized":[{"dns_name":"a"}]}`, `{"disabled":false,"preauthorized":[{"dns_name":"b"}]}`},
		"update_repository": {`""`, `"example/releases"`},
	}
	for _, d := range Definitions {
		if !d.Editable() {
			continue
		}
		pair, ok := examples[d.Key]
		switch {
		case allowsNothing[d.Key] != (d.grants == nil) || ok == allowsNothing[d.Key]:
			t.Errorf("%s: say in its definition when a change allows more, or list it here as a setting that allows nothing", d.Key)
		case ok && !Grants(d.Key, raw(pair[0]), raw(pair[1])):
			t.Errorf("%s: from %s to %s allows more and does not say so", d.Key, pair[0], pair[1])
		case ok && Grants(d.Key, raw(pair[1]), raw(pair[1])):
			t.Errorf("%s: the same value allows more", d.Key)
		}
	}
	for key, pair := range map[string][2]string{"device_allow_cidrs": {`["10.0.0.0/24"]`, `null`}, "worker_listen": {`"10.0.0.5:1"`, `""`},
		"private_acme_directories": {`{"https://ca.example.test/a":"10.0.0.1"}`, `null`}, "listen": {`"192.0.2.5:8443"`, `"10.0.0.5:8443"`},
		"staging_directories": {`null`, `[]`}, "request_policy": {`{"disabled":false,"preauthorized":[]}`, `{"disabled":true,"preauthorized":[]}`}} {
		if Grants(key, raw(pair[0]), raw(pair[1])) {
			t.Errorf("%s: from %s to %s allows less", key, pair[0], pair[1])
		}
	}
}

// restored puts the row into the state an ordinary restore leaves it in.
func (b *bench) restored() {
	b.Helper()
	b.must(b.db.Tx(b.Context(), func(tx *sql.Tx) error {
		_, err := store.HoldRestoredServerSettings(b.Context(), tx, b.clk.Now(), "A backup was restored.")
		return err
	}))
	b.boot()
}

// One decision covers everything that waits after a restore: what is ticked is
// used, the console address as a trial, and the rest is discarded.
func TestOneDecisionAfterARestore(t *testing.T) {
	b := newBench(t)
	b.must(b.db.Tx(b.Context(), func(tx *sql.Tx) error {
		row, err := store.GetServerSettings(b.Context(), tx)
		b.must(err)
		for key, value := range map[string]string{"device_allow_cidrs": `["10.20.0.0/16"]`, "lab_networks": `["10.30.0.0/16"]`, "staging_zones": `["example.test"]`,
			"listen": `"192.0.2.5:8443"`, "allow_public_listen": `true`} {
			row.Saved[key] = store.SavedSetting{Value: raw(value), Start: b.start[key], By: "admin-1"}
		}
		_, err = store.PutServerSettings(b.Context(), tx, row)
		return err
	}))
	b.restored()
	for _, key := range []string{"device_allow_cidrs", "lab_networks", "staging_zones", "listen", "allow_public_listen"} {
		if got := b.setting(key); !got.Restored || got.Held != HeldRestored || got.SavedValue == nil || got.Source != "file" {
			t.Fatalf("%s does not wait: %+v", key, got)
		}
	}
	decision := Values{"device_allow_cidrs": raw(`["10.20.0.0/16"]`), "listen": raw(`"192.0.2.5:8443"`), "allow_public_listen": raw(`true`), "lab_networks": nil, "staging_zones": nil}
	if err := b.svc.Save(b.Context(), Change{Revision: b.row().Revision, Values: decision}, b.admin); err == nil {
		t.Fatal("restored access was allowed without a fresh sign-in")
	}
	for _, part := range []Values{{"device_allow_cidrs": raw(`["10.20.0.0/16"]`)}, {"device_allow_cidrs": nil, "tick_seconds": raw("5")}} {
		if err := b.save(part); err == nil || !strings.Contains(err.Error(), "together") {
			t.Fatalf("a part of the decision was taken: %v", err)
		}
	}
	b.must(b.save(decision))
	b.boot()
	b.serve()
	row := b.row()
	if row.Trial == nil || len(row.Trial.Values) != 2 || row.Trial.Values["listen"] == nil {
		t.Fatalf("the console address is not tried: %+v", row.Trial)
	}
	if got := b.setting("device_allow_cidrs"); got.Held != "" || got.Source != "console" {
		t.Fatalf("the ticked value does not apply: %+v", got)
	}
	for _, key := range []string{"lab_networks", "staging_zones"} {
		if got := b.setting(key); got.Held != "" || got.Source != "file" || len(row.Saved[key].From) != 0 {
			t.Fatalf("the discarded value is still there: %+v", got)
		}
	}
	b.must(b.svc.Undo(b.Context(), b.trial(), b.admin))
	b.boot()
	if got := b.setting("device_allow_cidrs"); got.Source != "console" {
		t.Fatalf("taking back the address took back the rest: %+v", got)
	}
}

// With tenants the source of updates has no effect. It neither takes part in
// the decision nor blocks it, and if it can be used again some day, it waits
// for a decision of its own.
func TestARestoredSettingWithoutAnEffectDoesNotBlockTheDecision(t *testing.T) {
	b := newBench(t)
	b.start["update_repository"] = raw(`""`)
	b.must(b.db.Tx(b.Context(), func(tx *sql.Tx) error {
		_, err := store.PutServerSettings(b.Context(), tx, store.ServerSettings{Saved: map[string]store.SavedSetting{
			"update_repository":  {Value: raw(`"example/releases"`), Start: raw(`""`), By: "admin-1"},
			"device_allow_cidrs": {Value: raw(`["10.20.0.0/16"]`), Start: raw("null"), By: "admin-1"},
		}})
		return err
	}))
	const reason = "No effect here."
	b.unavailable = map[string]string{"update_repository": reason}
	b.restored()
	alert := func() string {
		open, err := store.ListAlertsByState(b.Context(), b.db.SQL(), "open")
		b.must(err)
		if len(open) == 0 {
			return ""
		}
		return open[0].Message
	}
	dormant := func() {
		t.Helper()
		got := b.setting("update_repository")
		if got.Restored || got.Held != "" || got.Source != "file" || got.Fixed != reason || string(b.svc.Running["update_repository"]) != `""` || !b.row().Saved["update_repository"].Restored {
			t.Fatalf("the source of updates: %+v", got)
		}
	}
	dormant()
	if text := alert(); !strings.Contains(text, "1 setting waits for you: Device networks > Production.") {
		t.Fatalf("the alert says %q", text)
	}
	if err := b.save(Values{"device_allow_cidrs": nil, "update_repository": nil}); err == nil {
		t.Fatal("a decision about a setting without an effect")
	}
	b.must(b.save(Values{"device_allow_cidrs": raw(`["10.20.0.0/16"]`)}))
	b.boot()
	dormant()
	if got := b.setting("device_allow_cidrs"); got.Source != "console" || got.Held != "" || alert() != "" {
		t.Fatalf("the decision does not apply: %+v, %q", got, alert())
	}

	b.unavailable = nil
	b.boot()
	if got := b.setting("update_repository"); !got.Restored || got.Source != "file" || !strings.Contains(alert(), "1 setting waits for you: Updates > Source of updates.") {
		t.Fatalf("the source of updates came back without a decision: %+v, %q", got, alert())
	}
	b.must(b.save(Values{"update_repository": nil}))
}

// The value before a change can come from the file, which nobody checked for a
// credential. A space in the path does not end the address.
func TestTheHistoryHidesACredentialOfTheFile(t *testing.T) {
	b := newBench(t)
	b.start["staging_directories"] = raw(`["https://ca.example.test/acme directory?token=hunter2"]`)
	b.must(b.save(Values{"staging_directories": raw(`["https://ca.example.test/dir"]`)}))
	var history string
	b.must(b.db.SQL().QueryRowContext(b.Context(), `SELECT detail FROM audit_log WHERE action='server_settings.changed'`).Scan(&history))
	if !strings.Contains(history, `"https://ca.example.test/acme%20directory`+hiddenPart+`"`) || strings.Contains(history, "hunter") {
		t.Errorf("recorded: %s", history)
	}
}

func TestAnAddressWithACredentialIsRefusedWithoutRepeatingIt(t *testing.T) {
	b := newBench(t)
	for _, entered := range []string{"https://robot:hunter2@ca.example.test/dir", "https://ca.example.test/dir?token=hunter2", "https://ca.example.test/dir#hunter2",
		`https:\/\/robot:hunter2@ca.example.test/dir`, "https://ca.example.test/dir" + hiddenPart} {
		_, err := b.svc.Review(b.Context(), Change{Revision: b.row().Revision, Values: Values{"staging_directories": raw(`["` + entered + `"]`)}})
		if err == nil || strings.Contains(err.Error(), "hunter") || !strings.Contains(err.Error(), "without a user name") {
			t.Errorf("%s: %v", entered, err)
		}
	}
	for in, want := range map[string]string{
		`the address https://robot:hunter2@ca.example.test/dir. It`: `the address https://ca.example.test/dir` + hiddenPart + `. It`,
		`"https://ca.example.test/dir" is known`:                    `"https://ca.example.test/dir" is known`,
		`"https://ca.example.test/%zz?token=hunter2" is not one`:    `"(address hidden, because it cannot be read)" is not one`,
		`"https://ca.example.test/dir?a=b hunter2" is not one`:      `"https://ca.example.test/dir` + hiddenPart + `" is not one`,
		`https://ca.example.test/dir?a=b hunter2`:                   `https://ca.example.test/dir` + hiddenPart,
		`https://ro bot:hunter2@ca.example.test/dir`:                `(address hidden, because it cannot be read)`,
		`https://ca.example.test/acme directory?token=hunter2`:      `https://ca.example.test/acme%20directory` + hiddenPart,
		`https://ca.example.test/acme directory#hunter2`:            `https://ca.example.test/acme%20directory` + hiddenPart,
		`https://robot:hunter2@ca.example.test/acme directory`:      `https://ca.example.test/acme` + hiddenPart + ` directory`,
		`https://a.example.test/d and https://u:hunter2@b.test/d`:   `(address hidden, because it cannot be read)`,
		`https://ca.example.test is not reachable`:                  `https://ca.example.test is not reachable`,
	} {
		if got := Hidden(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	plain := raw(`{"https://ca.example.test/dir":"10.0.0.1"}`)
	if string(Hidden(plain)) != string(plain) || strings.Contains(string(Hidden(raw(`{"https://ca.example.test/dir?hunter2":"10.0.0.1"}`))), "hunter2") {
		t.Error("the name of a pair")
	}
}

// "Allows more" compares what the values mean. The same comparison decides
// about the sign-in for a change and about waiting after a restore.
func TestAllowsMoreComparesTheMeaning(t *testing.T) {
	type pair struct {
		name, from, to string
		more           bool
	}
	const hash, other = `"aa11"`, `"bb22"`
	networks := []pair{
		{"narrower", `["10.0.0.0/8"]`, `["10.20.0.0/24"]`, false},
		{"one address of a network", `["10.0.0.0/8"]`, `["10.20.0.5"]`, false},
		{"equal", `["10.0.0.5"]`, `["10.0.0.5/32"]`, false},
		{"equal, host bits set", `["10.0.0.0/24"]`, `["10.0.0.7/24"]`, false},
		{"equal, in two halves", `["10.0.0.0/25","10.0.0.128/25"]`, `["10.0.0.0/24"]`, false},
		{"wider", `["10.20.0.0/24"]`, `["10.0.0.0/8"]`, true},
		{"all addresses", `["10.0.0.0/8"]`, `["0.0.0.0/0"]`, true},
		{"partly overlapping", `["10.0.0.0/24","10.0.1.0/24"]`, `["10.0.1.0/24","10.0.2.0/24"]`, true},
		{"one half is missing", `["10.0.0.0/25"]`, `["10.0.0.0/24"]`, true},
		{"from nothing", `null`, `["10.0.0.0/24"]`, true},
		{"to nothing", `["10.0.0.0/24"]`, `null`, false},
		{"IPv6, narrower", `["fd00::/8"]`, `["fd00:1::/64"]`, false},
		{"IPv6, wider", `["fd00:1::/64"]`, `["fd00::/8"]`, true},
		{"IPv6 does not contain IPv4", `["::/0"]`, `["10.0.0.0/24"]`, true},
		{"IPv4 does not contain IPv6", `["0.0.0.0/0"]`, `["fd00::/8"]`, true},
		{"IPv4 in IPv6, equal", `["10.0.0.5"]`, `["::ffff:10.0.0.5"]`, false},
		{"IPv4 in IPv6, new", `["10.0.0.5"]`, `["::ffff:10.0.0.6"]`, true},
		{"a network of IPv4 in IPv6 matches nothing", `["10.0.0.0/24"]`, `["::ffff:10.9.0.0/112"]`, false},
		{"and contains nothing", `["::ffff:10.0.0.0/104"]`, `["10.0.0.0/8"]`, true},
		{"reversed", `["10.0.0.0/24","10.0.2.0/24"]`, `["10.0.2.0/24","10.0.0.0/24"]`, false},
		{"duplicates", `["10.0.0.0/24"]`, `["10.0.0.0/24","10.0.0.0/24","10.0.0.5"]`, false},
		{"unreadable", `["10.0.0.0/24"]`, `["ten"]`, true},
	}
	reach := []pair{
		{"off", `"0.0.0.0:443"`, `""`, false},
		{"on", `""`, `"127.0.0.1:443"`, true},
		{"loopback in place of all", `"0.0.0.0:443"`, `"127.0.0.1:443"`, false},
		{"loopback in place of one", `"10.0.0.5:443"`, `"[::1]:443"`, false},
		{"one in place of all", `"0.0.0.0:443"`, `"10.0.0.5:443"`, false},
		{"one in place of all, without a host", `":443"`, `"10.0.0.5:443"`, false},
		{"IPv6 in place of all", `"0.0.0.0:443"`, `"[fd00::5]:443"`, false},
		{"all, written differently", `"0.0.0.0:443"`, `"[::]:443"`, false},
		{"private in place of public", `"192.0.2.5:443"`, `"10.0.0.5:443"`, false},
		{"another port", `"10.0.0.5:443"`, `"10.0.0.5:8443"`, false},
		{"IPv4 in IPv6, equal", `"10.0.0.5:443"`, `"[::ffff:10.0.0.5]:443"`, false},
		{"one in place of loopback", `"127.0.0.1:443"`, `"10.0.0.5:443"`, true},
		{"one in place of the name of loopback", `"localhost:443"`, `"10.0.0.5:443"`, true},
		{"all in place of one", `"192.0.2.5:443"`, `"0.0.0.0:443"`, true},
		{"all in place of loopback", `"127.0.0.1:443"`, `"[::]:443"`, true},
		{"public in place of private", `"10.0.0.5:443"`, `"192.0.2.5:443"`, true},
		{"another private one", `"10.0.0.5:443"`, `"10.9.0.5:443"`, true},
		{"another public one", `"192.0.2.5:443"`, `"198.51.100.5:443"`, true},
		{"unreadable", `"10.0.0.5:443"`, `"ten"`, true},
	}
	zones := []pair{
		{"narrower", `["example.test"]`, `["lab.example.test"]`, false},
		{"equal", `["example.test"]`, `["Example.test."]`, false},
		{"wider", `["lab.example.test"]`, `["example.test"]`, true},
		{"only the same ending", `["example.test"]`, `["otherexample.test"]`, true},
		{"partly overlapping", `["a.test","b.test"]`, `["b.test","c.test"]`, true},
		{"from nothing", `null`, `["example.test"]`, true},
		{"to nothing", `["example.test"]`, `null`, false},
		{"reversed", `["a.test","b.test"]`, `["b.test","a.test"]`, false},
		{"duplicates", `["a.test"]`, `["a.test","a.test","x.a.test"]`, false},
	}
	servers := []pair{
		{"narrower", `["10.0.0.53:53","10.0.0.54:53"]`, `["10.0.0.54:53"]`, false},
		{"wider", `["10.0.0.53:53"]`, `["10.0.0.53:53","10.0.0.54:53"]`, true},
		{"another port", `["10.0.0.53:53"]`, `["10.0.0.53:5353"]`, true},
		{"partly overlapping", `["10.0.0.53:53","10.0.0.54:53"]`, `["10.0.0.54:53","10.0.0.55:53"]`, true},
		{"from nothing", `null`, `["10.0.0.53:53"]`, true},
		{"to nothing", `["10.0.0.53:53"]`, `null`, false},
		{"IPv6, equal", `["[fd00::53]:53"]`, `["[FD00:0::53]:53"]`, false},
		{"IPv4 in IPv6, equal", `["10.0.0.53:53"]`, `["[::ffff:10.0.0.53]:53"]`, false},
		{"a name, equal", `["dns.example.test:53"]`, `["DNS.example.test:53"]`, false},
		{"reversed and duplicates", `["10.0.0.53:53","10.0.0.54:53"]`, `["10.0.0.54:53","10.0.0.53:53","10.0.0.54:53"]`, false},
	}
	on := []pair{{"on", `false`, `true`, true}, {"off", `true`, `false`, false}, {"on before", `true`, `true`, false}, {"not set", `null`, `false`, false}}
	off := []pair{{"off", `true`, `false`, true}, {"on", `false`, `true`, false}, {"not set", `null`, `false`, false}}
	for key, pairs := range map[string][]pair{
		"device_allow_cidrs": networks, "staging_device_networks": networks, "lab_networks": networks, "scan_allow_cidrs": networks,
		"listen": reach, "worker_listen": reach, "est_listen": reach, "http_validation_listen": reach, "tls_validation_listen": reach,
		"staging_zones": zones, "dns_resolvers": servers, "acme_validation_resolvers": servers,
		"allow_public_listen": on, "disable_worker_adoption": off, "disable_unassigned_worker_adoption": off,
		"staging_directories": {
			{"one of the built-in", `null`, `["` + LetsEncryptStaging + `"]`, false},
			{"the built-in, written out and reversed", `null`, `["` + GoogleStaging + `","` + LetsEncryptStaging + `"]`, false},
			{"the built-in again", `["` + GoogleStaging + `","` + LetsEncryptStaging + `"]`, `null`, false},
			{"the built-in in place of one", `["` + LetsEncryptStaging + `"]`, `null`, true},
			{"wider", `null`, `["https://ca.example.test/dir"]`, true},
			{"from nothing", `[]`, `null`, true},
			{"to nothing", `null`, `[]`, false},
			{"another path", `["https://ca.example.test/dir"]`, `["https://ca.example.test/dir/2"]`, true},
			{"another port", `["https://ca.example.test/dir"]`, `["https://ca.example.test:8443/dir"]`, true},
			{"another spelling", `["https://ca.example.test/dir"]`, `["https://CA.example.test.:443/dir/"]`, false},
			{"another spelling, the other one removed", `["https://a.example.test/dir","https://b.example.test/dir"]`, `["https://a.example.test/dir/"]`, false},
			{"another spelling and a further one", `["https://a.example.test/dir"]`, `["https://a.example.test/dir/","https://b.example.test/dir"]`, true},
			{"duplicates", `["https://ca.example.test/dir"]`, `["https://ca.example.test/dir","https://ca.example.test/dir"]`, false},
		},
		"private_acme_directories": {
			{"narrower", `{"https://a.example.test/d":"10.0.0.1","https://b.example.test/d":"10.0.0.2"}`, `{"https://b.example.test/d":"10.0.0.2"}`, false},
			{"wider", `{"https://a.example.test/d":"10.0.0.1"}`, `{"https://a.example.test/d":"10.0.0.1","https://b.example.test/d":"10.0.0.2"}`, true},
			{"another address", `{"https://a.example.test/d":"10.0.0.1"}`, `{"https://a.example.test/d":"10.0.0.2"}`, true},
			{"another spelling", `{"https://a.example.test/d":"10.0.0.1"}`, `{"https://a.example.test/d/":"10.0.0.1"}`, true},
			{"IPv6, equal", `{"https://a.example.test/d":"fd00::1"}`, `{"https://a.example.test/d":"FD00:0::1"}`, false},
			{"from nothing", `null`, `{"https://a.example.test/d":"10.0.0.1"}`, true},
			{"to nothing", `{"https://a.example.test/d":"10.0.0.1"}`, `null`, false},
		},
		"dns_zone_servers": {
			{"narrower", `{"a.test":["10.0.0.1:53","10.0.0.2:53"],"b.test":["10.0.0.3:53"]}`, `{"a.test":["10.0.0.2:53"]}`, false},
			{"wider", `{"a.test":["10.0.0.1:53"]}`, `{"a.test":["10.0.0.1:53","10.0.0.2:53"]}`, true},
			{"the servers of another zone", `{"a.test":["10.0.0.1:53"],"b.test":["10.0.0.2:53"]}`, `{"a.test":["10.0.0.2:53"]}`, true},
			{"reversed and duplicates", `{"a.test":["10.0.0.1:53","10.0.0.2:53"]}`, `{"a.test":["10.0.0.2:53","10.0.0.1:53","10.0.0.2:53"]}`, false},
			{"to nothing", `{"a.test":["10.0.0.1:53"]}`, `null`, false},
		},
		"issuing_ca_trust_anchors": {
			{"narrower", `{"lab":[` + hash + `,` + other + `]}`, `{"lab":[` + other + `]}`, false},
			{"wider", `{"lab":[` + hash + `]}`, `{"lab":[` + hash + `,` + other + `]}`, true},
			{"another environment", `{"production":[` + hash + `]}`, `{"lab":[` + hash + `]}`, true},
			{"reversed and duplicates", `{"lab":[` + hash + `,` + other + `]}`, `{"lab":[` + other + `,` + hash + `,` + other + `]}`, false},
			{"to nothing", `{"lab":[` + hash + `]}`, `{}`, false},
		},
		"request_policy": {
			{"narrower", `{"disabled":false,"preauthorized":[{"dns_name":"a"},{"dns_name":"b"}]}`, `{"disabled":false,"preauthorized":[{"dns_name":"b"}]}`, false},
			{"wider", `{"disabled":false,"preauthorized":[{"dns_name":"a"}]}`, `{"disabled":false,"preauthorized":[{"dns_name":"b"},{"dns_name":"a"}]}`, true},
			{"reversed and duplicates", `{"disabled":false,"preauthorized":[{"dns_name":"a"},{"dns_name":"b"}]}`, `{"disabled":false,"preauthorized":[{"dns_name":"b"},{"dns_name":"a"},{"dns_name":"b"}]}`, false},
			{"accepted again", `{"disabled":true,"preauthorized":null}`, `{"disabled":false,"preauthorized":null}`, true},
			{"a rule while nothing is accepted", `{"disabled":false,"preauthorized":null}`, `{"disabled":true,"preauthorized":[{"dns_name":"a"}]}`, false},
		},
		"update_repository": {{"equal", `"example/releases"`, `"Example/releases"`, false}, {"another one", `"example/releases"`, `"example/other"`, true},
			{"from nothing", `""`, `"example/releases"`, true}, {"to nothing", `"example/releases"`, `""`, false}},
	} {
		for _, p := range pairs {
			if got := Grants(key, raw(p.from), raw(p.to)); got != p.more {
				t.Errorf("%s, %s: from %s to %s allows more: %t", key, p.name, p.from, p.to, got)
			}
		}
	}
}

// A restored value that is as narrow as the start value or narrower applies at
// once. The start value in its place would open what the console had closed.
func TestARestoreNeverWidensAccess(t *testing.T) {
	b := newBench(t)
	narrowed := map[string][2]string{
		"device_allow_cidrs": {`["10.0.0.0/8"]`, `["10.20.0.0/24"]`}, "scan_allow_cidrs": {`["10.0.0.0/8"]`, `["10.20.0.0/24"]`},
		"staging_zones": {`["example.test"]`, `["lab.example.test"]`}, "est_listen": {`"0.0.0.0:18446"`, `"127.0.0.1:18446"`},
	}
	saved := map[string]store.SavedSetting{}
	for key, value := range narrowed {
		b.start[key] = raw(value[0])
		saved[key] = store.SavedSetting{Value: raw(value[1]), Start: raw(value[0]), By: "admin-1"}
	}
	b.start["lab_networks"] = raw(`["10.30.0.0/16"]`)
	saved["lab_networks"] = store.SavedSetting{Value: raw(`["10.30.0.0/16","10.31.0.0/16"]`), Start: b.start["lab_networks"], By: "admin-1"}
	b.must(b.db.Tx(b.Context(), func(tx *sql.Tx) error {
		_, err := store.PutServerSettings(b.Context(), tx, store.ServerSettings{Saved: saved})
		return err
	}))
	check := func(when string) {
		t.Helper()
		for key, value := range narrowed {
			if got := b.setting(key); string(b.svc.Running[key]) != value[1] || got.Held != "" || got.Restored || got.Source != "console" {
				t.Errorf("%s, %s: %s is in use, %+v", when, key, b.svc.Running[key], got)
			}
		}
		if got := b.setting("lab_networks"); !got.Restored || string(b.svc.Running["lab_networks"]) != string(b.start["lab_networks"]) {
			t.Errorf("%s: the wider value does not wait: %+v", when, got)
		}
	}
	b.restored()
	check("after the restore")
	// The file of another server allows even more. That is no reason to use it.
	b.start["device_allow_cidrs"] = raw(`["0.0.0.0/0"]`)
	b.boot()
	check("with another file")
}

// The audit log says that this was the decision after a restore, what was used
// and what was discarded, without a credential.
func TestTheDecisionAfterARestoreIsRecorded(t *testing.T) {
	b := newBench(t)
	b.start["staging_directories"] = raw(`[]`)
	b.must(b.db.Tx(b.Context(), func(tx *sql.Tx) error {
		_, err := store.PutServerSettings(b.Context(), tx, store.ServerSettings{Saved: map[string]store.SavedSetting{
			"lab_networks":        {Value: raw(`["10.30.0.0/16"]`), Start: b.start["lab_networks"], By: "admin-1"},
			"staging_directories": {Value: raw(`["https://robot:hunter2@ca.example.test/dir"]`), Start: b.start["staging_directories"], By: "admin-1"},
		}})
		return err
	}))
	b.restored()
	b.must(b.save(Values{"lab_networks": raw(`["10.30.0.0/16"]`), "staging_directories": nil}))
	b.boot()
	b.must(b.save(Values{"tick_seconds": raw("7")}))
	rows, err := b.db.SQL().QueryContext(b.Context(), `SELECT json_extract(detail,'$.decision_after_restore') FROM audit_log WHERE action='server_settings.changed' ORDER BY seq`)
	b.must(err)
	defer rows.Close()
	var got []string
	for rows.Next() {
		var decision sql.NullString
		b.must(rows.Scan(&decision))
		got = append(got, decision.String)
	}
	b.must(rows.Err())
	want := `{"discarded":{"staging_directories":["https://ca.example.test/dir` + hiddenPart + `"]},"used":{"lab_networks":["10.30.0.0/16"]}}`
	if len(got) != 2 || got[0] != want || got[1] != "" {
		t.Errorf("recorded: %q", got)
	}
}

// A recent confirmation covers a change, unless it lets somebody in for good or
// takes a person out of a decision. Taking such a thing back is covered again.
func TestWhichSettingsAlwaysAsk(t *testing.T) {
	b := newBench(t)
	recent := approval.WithConfirmation(b.Context(), authn.Confirmation{Method: "password", At: b.clk.Now(), Reused: true},
		func(context.Context, store.Querier) error { return nil })
	for _, c := range []struct {
		key, less, more string
		asks            bool
	}{
		{"allow_public_listen", `false`, `true`, true},
		{"disable_worker_adoption", `true`, `false`, true},
		{"disable_unassigned_worker_adoption", `true`, `false`, true},
		{"staging_device_networks", `[]`, `["10.7.0.0/24"]`, true},
		{"lab_networks", `[]`, `["10.8.0.0/24"]`, true},
		{"staging_directories", `[]`, `["https://ca.example.test/dir"]`, true},
		{"issuing_ca_trust_anchors", `{}`, `{"staging":["` + strings.Repeat("ab", 32) + `"]}`, true},
		{"staging_zones", `[]`, `["lab.example.test"]`, true},
		{"request_policy", `{"disabled":true}`, `{"disabled":false}`, true},
		{"update_repository", `""`, `"example/releases"`, true},
		{"worker_listen", `""`, `"10.0.0.5:9443"`, false},
		{"est_listen", `""`, `"10.0.0.5:9444"`, false},
		{"scan_allow_cidrs", `[]`, `["10.9.0.0/24"]`, false},
		{"device_allow_cidrs", `[]`, `["10.9.0.0/24"]`, false},
		{"dns_resolvers", `[]`, `["10.0.0.53:53"]`, false},
		{"private_acme_directories", `{}`, `{"https://ca.example.test/a":"10.0.0.1"}`, false},
	} {
		d, _ := Find(c.key)
		if (d.Asks != "") != c.asks {
			t.Errorf("%s: the table says %q", c.key, d.Asks)
		}
		for _, way := range [][2]string{{c.less, c.more}, {c.more, c.less}} {
			b.start[c.key] = raw(way[0])
			b.boot()
			change := Change{Revision: b.row().Revision, Values: Values{c.key: raw(way[1])}}
			asks := c.asks && way[1] == c.more
			review, err := b.svc.Review(b.Context(), change)
			b.must(err)
			if review.Fresh != asks {
				t.Errorf("%s to %s: the review says fresh: %t", c.key, way[1], review.Fresh)
			}
			if err := b.svc.Save(recent, change, b.admin); (err != nil) != asks {
				t.Errorf("%s to %s with a recent confirmation: %v", c.key, way[1], err)
			} else if err != nil {
				b.must(b.svc.Save(b.signedIn(), change, b.admin))
			}
			_, err = ApplyOrder(b.Context(), b.db, b.journal, b.clk.Now(), Order{Key: c.key, Actor: "cli:root"})
			b.must(err)
		}
		delete(b.start, c.key)
	}
	for _, d := range Definitions {
		if d.Asks != "" && d.grants == nil {
			t.Errorf("%s asks for something it never allows", d.Key)
		}
	}
}
