package linuxsteps

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const leaf = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func owner(uid, gid int, mode string) *workerchan.LinuxFileOwner {
	return &workerchan.LinuxFileOwner{UID: uid, GID: gid, Mode: mode}
}

func use(cert, key string, blockers ...string) workerchan.LinuxServiceUse {
	return workerchan.LinuxServiceUse{Config: "/etc/nginx/sites-enabled/www", Line: 12, Layout: "separate", State: "read", Certificate: cert, Key: key,
		Fingerprint: leaf, CertFile: owner(0, 0, "0644"), KeyFile: owner(0, 0, "0600"), Kind: "nginx", Blockers: blockers}
}

func service(id, unit string, uses ...workerchan.LinuxServiceUse) workerchan.LinuxService {
	return workerchan.LinuxService{ID: id, Label: linuxservices.Lookup(id).Label, Unit: unit, State: "running", Uses: uses}
}

func plansWithScope(t *testing.T, scope *linuxbinding.HostScope, services ...workerchan.LinuxService) []Plan {
	t.Helper()
	report := &workerchan.LinuxServices{Status: "read", Services: services}
	if !report.Valid() {
		t.Fatal("the test report is not valid")
	}
	return Build(workerchan.InventoryResult{LinuxServices: report,
		Certificates: []workerchan.Installed{{Fingerprint: leaf, NotAfter: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}}}, scope)
}

func plans(t *testing.T, services ...workerchan.LinuxService) []Plan {
	return plansWithScope(t, nil, services...)
}

func commands(p Plan) (out []string) {
	for _, s := range p.Steps {
		for _, c := range s.Commands {
			out = append(out, c.Command)
		}
	}
	return out
}

func has(t *testing.T, p Plan, want ...string) {
	t.Helper()
	got := strings.Join(commands(p), "\n")
	for _, line := range want {
		if !strings.Contains("\n"+got+"\n", "\n"+line+"\n") {
			t.Errorf("missing command:\n%s\nin:\n%s", line, got)
		}
	}
}

func TestNginxBehindCertbot(t *testing.T) {
	t.Parallel()
	u := use("/etc/letsencrypt/live/www.example.test/fullchain.pem", "/etc/letsencrypt/live/www.example.test/privkey.pem", "acme_client", "unit_not_allowed")
	second := u
	second.Line = 30
	got := plans(t, service("nginx", "nginx.service", u, second, u))
	if len(got) != 1 {
		t.Fatalf("%d plans for one certificate", len(got))
	}
	p := got[0]
	if p.Unavailable != "" || p.Directory != "/etc/nginx-tls" || p.NotAfter == nil || p.Convert {
		t.Fatalf("plan: %+v", p)
	}
	want := []string{
		"sudo install -d -o root -g root -m 0755 -- /etc/nginx-tls",
		"sudo test '!' -e /etc/nginx-tls/www.example.test.pem && sudo install -o 0 -g 0 -m 0644 -- /etc/letsencrypt/live/www.example.test/fullchain.pem /etc/nginx-tls/www.example.test.pem",
		"sudo test '!' -e /etc/nginx-tls/www.example.test.key && sudo install -o 0 -g 0 -m 0600 -- /etc/letsencrypt/live/www.example.test/privkey.pem /etc/nginx-tls/www.example.test.key",
		"sudo test '!' -e /root/before-vernimp_etc_nginx_sites-enabled_www && sudo cp -p -- /etc/nginx/sites-enabled/www /root/before-vernimp_etc_nginx_sites-enabled_www",
		"sudo grep -nHF -e /etc/letsencrypt/live/www.example.test/fullchain.pem -e /etc/letsencrypt/live/www.example.test/privkey.pem -- /etc/nginx/sites-enabled/www",
		"sudo /usr/sbin/nginx -t",
		"sudo systemctl reload -- nginx.service",
		"sudo systemctl is-active -- nginx.service",
		"sudo vernimp-agent allow --path /etc/nginx-tls",
		"sudo vernimp-agent allow --service nginx --unit nginx.service",
		"sudo mv -n -- /etc/letsencrypt/renewal/www.example.test.conf /etc/letsencrypt/renewal/www.example.test.conf.disabled",
	}
	if strings.Join(commands(p), "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands:\n%s", strings.Join(commands(p), "\n"))
	}
	var lines []Line
	for _, s := range p.Steps {
		lines = append(lines, s.Lines...)
		if len(s.Commands) > 0 && s.Undo == nil {
			t.Errorf("step %q does not say how to undo it", s.Title)
		}
	}
	if len(lines) != 3 || lines[0].Line != 12 || lines[2].Line != 30 || lines[1].Line != 0 ||
		lines[0].Written != "ssl_certificate /etc/nginx-tls/www.example.test.pem;" || lines[1].Written != "ssl_certificate_key /etc/nginx-tls/www.example.test.key;" {
		t.Fatalf("lines: %+v", lines)
	}
	if last := p.Steps[len(p.Steps)-1]; !strings.HasPrefix(last.Title, "After the first verified delivery") {
		t.Fatalf("the previous renewal must stop last, not before %q", last.Title)
	}
}

// The examples in the documentation are what the console shows.
func TestDocumentedExamples(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/agents/LINUX-SERVICES.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		documented[strings.TrimSpace(line)] = true
	}
	web := use("/etc/letsencrypt/live/www.example.test/fullchain.pem", "/etc/letsencrypt/live/www.example.test/privkey.pem", "acme_client", "unit_not_allowed")
	java := workerchan.LinuxServiceUse{Config: "/etc/tomcat10/server.xml", Line: 88, Layout: "jks", State: "read", Certificate: "/etc/tomcat10/server.jks",
		CertFile: owner(0, 991, "0640"), Blockers: []string{"java_keystore"}}
	for _, p := range plans(t, service("nginx", "nginx.service", web), service("tomcat", "tomcat10.service", java)) {
		for _, s := range p.Steps {
			for _, c := range s.Commands {
				if !documented[c.Command] {
					t.Errorf("%s: the document misses the command\n%s", p.Label, c.Command)
				}
			}
			for _, l := range s.Lines {
				if l.Written != "" && !documented[l.Written] {
					t.Errorf("%s: the document misses the line\n%s", p.Label, l.Written)
				}
			}
		}
	}
}

func TestCertbotStaysWhileAnotherServiceNeedsIt(t *testing.T) {
	t.Parallel()
	u := use("/etc/letsencrypt/live/www.example.test/fullchain.pem", "/etc/letsencrypt/live/www.example.test/privkey.pem", "acme_client")
	mail := u
	mail.Config = "/etc/postfix/main.cf"
	for _, p := range plans(t, service("nginx", "nginx.service", u), service("postfix", "postfix.service", mail)) {
		if got := strings.Join(commands(p), "\n"); strings.Contains(got, "/renewal/") {
			t.Errorf("%s: certbot would stop for another service:\n%s", p.Service, got)
		}
		other := map[string]string{"nginx": "Postfix", "postfix": "nginx"}[p.Service]
		if text := p.Steps[len(p.Steps)-1].Text; !strings.Contains(text, other+" still uses the certbot certificate www.example.test") {
			t.Errorf("%s: %s", p.Service, text)
		}
	}
}

func TestJavaKeystore(t *testing.T) {
	t.Parallel()
	u := workerchan.LinuxServiceUse{Config: "/etc/tomcat10/server.xml", Line: 88, Layout: "jks", State: "read", Certificate: "/etc/tomcat10/server.jks",
		CertFile: owner(0, 991, "0640"), Blockers: []string{"java_keystore"}}
	p := plans(t, service("tomcat", "tomcat10.service", u))[0]
	if !p.Convert || p.Unavailable != "" {
		t.Fatalf("plan: %+v", p)
	}
	has(t, p,
		"sudo keytool -list -keystore /etc/tomcat10/server.jks",
		"sudo keytool -importkeystore -srckeystore /etc/tomcat10/server.jks -destkeystore /root/vernimp-server.p12 -deststoretype PKCS12",
		"sudo test '!' -e /etc/tomcat-tls/server.p12 && sudo install -o 0 -g 991 -m 0640 -- /root/vernimp-server.p12 /etc/tomcat-tls/server.p12 && sudo rm -- /root/vernimp-server.p12",
		"sudo systemctl restart -- tomcat10.service",
		"sudo vernimp-agent allow --path /etc/tomcat-tls --uids 0 --gids 0,991",
		"sudo vernimp-agent allow --service tomcat --unit tomcat10.service --profile pkcs12_unit")
	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), `certificateKeystoreType=\"PKCS12\"`) || !strings.Contains(string(raw), "no test, so a mistake shows only now") {
		t.Error("the type of the keystore or the missing test is not mentioned")
	}
	// keytool must ask. An option would put the password into the process list.
	if regexp.MustCompile(`(?i)-(src|dest)?(store|key)pass`).MatchString(strings.Join(commands(p), "\n")) {
		t.Error("a command carries a password option")
	}
}

func TestOwnersAndNames(t *testing.T) {
	t.Parallel()
	first := use("/etc/ssl/certs/db.pem", "/etc/ssl/private/db.key", "shared_directory")
	first.Config, first.KeyFile = "/etc/postgresql/17/main/postgresql.conf", owner(0, 115, "0640")
	second := use("/srv/link/db.pem", "/srv/link/db.key", "symbolic_link")
	second.Config, second.KeyFile = first.Config, owner(114, 120, "0600")
	managed := use("/etc/postgresql-tls/db.pem", "/etc/postgresql-tls/db.key")
	managed.Config, managed.KeyFile = first.Config, owner(200, 201, "0640")
	got := plans(t, service("postgresql", "postgresql@17-main.service", first, second, managed))
	if len(got) != 2 {
		t.Fatalf("%d plans", len(got))
	}
	// Neither plan may take the name of an existing file, and both write the
	// same grant, because a grant replaces the earlier one.
	for _, p := range got {
		has(t, p, "sudo vernimp-agent allow --path /etc/postgresql-tls --uids 0,114,200 --gids 0,115,201")
		if strings.Contains(strings.Join(commands(p), "\n"), " /etc/postgresql-tls/db.") {
			t.Error("a step writes to a file that is in use")
		}
	}
	has(t, got[0], "sudo test '!' -e /etc/postgresql-tls/db-2.key && sudo install -o 0 -g 115 -m 0640 -- /etc/ssl/private/db.key /etc/postgresql-tls/db-2.key")
	has(t, got[1], "sudo test '!' -e /etc/postgresql-tls/db-3.key && sudo install -o 114 -g 0 -m 0600 -- /srv/link/db.key /etc/postgresql-tls/db-3.key")

	open := use("/etc/ssl/a.pem", "/etc/ssl/a.key", "shared_directory")
	open.KeyFile = owner(0, 0, "0644")
	p := plans(t, service("nginx", "nginx.service", open))[0]
	has(t, p, "sudo test '!' -e /etc/nginx-tls/a.key && sudo install -o 0 -g 0 -m 0600 -- /etc/ssl/a.key /etc/nginx-tls/a.key")
	if !strings.Contains(p.Steps[1].Text, "Every account on the computer can read the current file with the key") {
		t.Error("the loss of world access is not mentioned")
	}
}

func TestHAProxyFindsTheKeyByName(t *testing.T) {
	t.Parallel()
	u := use("/etc/ssl/site.pem", "/etc/ssl/site.pem.key", "shared_directory")
	u.Config, u.Kind = "/etc/haproxy/haproxy.cfg", "haproxy"
	p := plans(t, service("haproxy", "haproxy.service", u))[0]
	has(t, p, "sudo test '!' -e /etc/haproxy-tls/site.pem.key && sudo install -o 0 -g 0 -m 0600 -- /etc/ssl/site.pem.key /etc/haproxy-tls/site.pem.key",
		"sudo /usr/sbin/haproxy -c -f /etc/haproxy/haproxy.cfg")
	for _, s := range p.Steps {
		if len(s.Lines) > 1 {
			t.Errorf("lines: %+v", s.Lines)
		}
	}
}

func TestOpenLDAPDatabaseIsNotEdited(t *testing.T) {
	t.Parallel()
	u := use("/etc/ssl/ldap.pem", "/etc/ssl/ldap.key", "shared_directory")
	u.Config, u.Kind = "/etc/ldap/slapd.d/cn=config.ldif", "generic_unit"
	p := plans(t, service("openldap", "slapd.service", u))[0]
	got := strings.Join(commands(p), "\n")
	if strings.Contains(got, "slapd.d") || !strings.Contains(got, "replace: olcTLSCertificateFile\nolcTLSCertificateFile: /etc/openldap-tls/ldap.pem\n-\nreplace: olcTLSCertificateKeyFile\nolcTLSCertificateKeyFile: /etc/openldap-tls/ldap.key\nEOF") {
		t.Errorf("commands:\n%s", got)
	}
}

func TestCommandLineOfTheUnit(t *testing.T) {
	t.Parallel()
	u := workerchan.LinuxServiceUse{Layout: "jks", State: "read", Certificate: "/var/lib/jenkins/k.jks", CertFile: owner(105, 110, "0600"), Blockers: []string{"java_keystore"}}
	p := plans(t, service("jenkins", "jenkins.service", u))[0]
	has(t, p, "sudo systemctl cat -- jenkins.service", "sudo systemctl edit -- jenkins.service")
	// UniFi has one fixed place and no setting for it.
	if p := plans(t, service("unifi", "unifi.service", u))[0]; !strings.Contains(p.Unavailable, "standard location") || len(p.Steps) != 0 {
		t.Errorf("UniFi: %+v", p)
	}
}

func TestStepsNeedCompleteFacts(t *testing.T) {
	t.Parallel()
	base := func() workerchan.LinuxServiceUse { return use("/etc/ssl/a.pem", "/etc/ssl/a.key", "shared_directory") }
	for name, tc := range map[string]struct {
		id, unit, want string
		change         func(*workerchan.LinuxServiceUse)
	}{
		"owner unknown":    {"nginx", "nginx.service", "owner and mode", func(u *workerchan.LinuxServiceUse) { u.KeyFile = nil }},
		"key unknown":      {"nginx", "nginx.service", "private key", func(u *workerchan.LinuxServiceUse) { u.Blockers, u.Key = append(u.Blockers, "key_unknown"), "" }},
		"no unit":          {"nginx", "", "No single systemd unit", func(*workerchan.LinuxServiceUse) {}},
		"foreign unit":     {"nginx", "sshd.service", "no verified test", func(*workerchan.LinuxServiceUse) {}},
		"other instance":   {"haproxy", "haproxy@web.service", "no verified test", func(*workerchan.LinuxServiceUse) {}},
		"no RADIUS unit":   {"freeradius", "", "No single systemd unit", func(*workerchan.LinuxServiceUse) {}},
		"keys stay":        {"strongswan", "strongswan.service", "reads private keys only from its own directories", func(*workerchan.LinuxServiceUse) {}},
		"reported only":    {"389ds", "dirsrv@a.service", "does not deliver", func(*workerchan.LinuxServiceUse) {}},
		"MySQL instance":   {"mysql", "mariadb@a.service", "no verified test", func(*workerchan.LinuxServiceUse) {}},
		"container":        {"nginx", "nginx.service", "does not deliver", func(u *workerchan.LinuxServiceUse) { u.Container = "web" }},
		"combined Postfix": {"postfix", "postfix.service", "separate files", func(u *workerchan.LinuxServiceUse) { u.Layout, u.Key, u.KeyFile = "combined", "", nil }},
		"unknown layout":   {"nginx", "nginx.service", "format", func(u *workerchan.LinuxServiceUse) { u.Layout = "unknown" }},
	} {
		u := base()
		tc.change(&u)
		got := plans(t, service(tc.id, tc.unit, u))
		if len(got) != 1 || !strings.Contains(got[0].Unavailable, tc.want) || len(got[0].Steps) != 0 || got[0].Directory != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	unknown := service("nginx", "nginx.service", base())
	unknown.ID = "not-in-catalogue"
	if got := plans(t, unknown); len(got) != 1 || got[0].Unavailable == "" || len(got[0].Steps) != 0 {
		t.Errorf("unknown service: %+v", got)
	}
	if got := plans(t, service("nginx", "nginx.service", use("/srv/a.pem", "/srv/a.key", "path_not_allowed"))); len(got) != 0 {
		t.Errorf("a place that needs only a grant got steps: %+v", got)
	}
	if got := Build(workerchan.InventoryResult{}, nil); got == nil || len(got) != 0 {
		t.Errorf("no report: %+v", got)
	}
}

// words splits a command the way a POSIX shell does, for the quoting this
// package uses. ok is false if a character outside quotes is special.
func words(line string) (out []string, ok bool) {
	word, quoted, started := "", false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quoted && c == '\'':
			quoted = false
		case quoted:
			word += string(c)
		case c == '\'':
			quoted, started = true, true
		case c == '\\' && i+1 < len(line) && line[i+1] == '\'':
			i++
			word, started = word+"'", true
		case c == ' ':
			if started {
				out = append(out, word)
			}
			word, started = "", false
		case plainWord.MatchString(string(c)):
			word, started = word+string(c), true
		default:
			return nil, false
		}
	}
	if started {
		out = append(out, word)
	}
	return out, !quoted
}

// A path can hold every printable character. It must stay one argument.
func TestHostilePathsStayArguments(t *testing.T) {
	t.Parallel()
	for _, evil := range []string{"/srv/a b/'; id; '", "/srv/$(id)/`id`", `/srv/"&& id #`, "/srv/!!/*?[a]", `/srv/\'x`, "/srv/-e ~|>x", "/etc/letsencrypt/live/a';id;'/x"} {
		u := use(evil+"/c.pem", evil+"/k.key", "symbolic_link")
		u.Config = evil + "/site.conf"
		p := plans(t, service("nginx", "nginx.service", u))[0]
		if p.Unavailable != "" {
			t.Fatal(p.Unavailable)
		}
		seen := map[string]bool{}
		all := commands(p)
		for _, s := range p.Steps {
			if s.Undo != nil {
				all = append(all, s.Undo.Commands...)
			}
		}
		for _, command := range all {
			for part := range strings.SplitSeq(command, " && sudo ") {
				args, ok := words(part)
				if !ok {
					t.Fatalf("a special character is not quoted: %s", command)
				}
				for _, a := range args {
					seen[a] = true
				}
			}
		}
		for _, name := range []string{u.Certificate, u.Key, u.Config} {
			if !seen[name] {
				t.Errorf("%s is not one argument in:\n%s", name, strings.Join(all, "\n"))
			}
		}
		for _, s := range p.Steps {
			for _, l := range s.Lines {
				if !regexp.MustCompile(`^/etc/nginx-tls/[a-zA-Z0-9._-]+$`).MatchString(l.New) || path.Clean(l.New) != l.New {
					t.Errorf("new path %q", l.New)
				}
			}
		}
	}
}

func TestContainerGetsNewMounts(t *testing.T) {
	t.Parallel()
	in := func(name, unit, config string) workerchan.LinuxServiceUse {
		u := use("/etc/letsencrypt/live/web.example.test/fullchain.pem", "/etc/letsencrypt/live/web.example.test/privkey.pem", "acme_client", "unit_not_allowed")
		u.Container, u.Unit, u.Config, u.Line = name, unit, config, 0
		return u
	}
	docker := in("web", "vernimp-container@web.service", "/var/lib/docker/containers/ab/config.v2.json")
	quadlet := in("proxy", "proxy.service", "/etc/containers/systemd/proxy.container")
	p := plans(t, service("containers", "docker.service", docker, quadlet))[0]
	if p.Unit != "" || p.Containers != "the containers web, proxy" || p.Directory != "/etc/containers-tls" {
		t.Fatalf("plan: %+v", p)
	}
	has(t, p, "sudo docker container inspect --format '{{json .Mounts}}' -- web", "sudo grep -nH -e '^Volume=' -- /etc/containers/systemd/proxy.container",
		"sudo docker compose up -d", "sudo systemctl daemon-reload", "sudo systemctl restart -- proxy.service",
		"sudo vernimp-agent allow --container web", "sudo vernimp-agent allow --quadlet proxy.service", "sudo vernimp-agent allow --path /etc/containers-tls")
	lines := p.Steps[2].Lines
	if len(lines) != 4 || lines[0].File != "Definition of web" || lines[2].File != "/etc/containers/systemd/proxy.container" || lines[1].New != "/etc/containers-tls/web.example.test.key" {
		t.Errorf("lines: %+v", lines)
	}
	for _, s := range p.Steps {
		for _, c := range s.Commands {
			// Neither the engine nor its own files are ever touched.
			if strings.Contains(c.Command, "docker.service") || strings.Contains(c.Command, "/var/lib/docker") {
				t.Errorf("command: %s", c.Command)
			}
		}
	}
	bad := docker
	bad.Unit = ""
	keystore := docker
	keystore.Layout = "jks"
	for want, u := range map[string]workerchan.LinuxServiceUse{"does not fit a grant": bad, "PEM files only": keystore} {
		if p := plans(t, service("containers", "docker.service", u))[0]; !strings.Contains(p.Unavailable, want) || len(p.Steps) != 0 {
			t.Errorf("%s: %+v", want, p)
		}
	}
}

// VERNIMP never runs the script of Harbor, so the steps have to be complete.
func TestHarborStepsForAPerson(t *testing.T) {
	t.Parallel()
	harbor := func(change func(*workerchan.LinuxServiceUse)) Plan {
		u := use("/data/cert/hub.crt", "/data/cert/hub.key", "container", "path_not_allowed")
		u.Config, u.Kind, u.Names, u.Port = "/opt/harbor/harbor.yml", "", []string{"hub.example.test"}, 443
		u.KeyFile = owner(0, 10000, "0640")
		change(&u)
		return plans(t, service(harborID, "", u))[0]
	}
	p := harbor(func(*workerchan.LinuxServiceUse) {})
	if p.Directory != "" || p.Unit != "" || len(p.Steps) != 4 {
		t.Fatalf("files in place: %+v", p)
	}
	run := []string{"sudo sh -c 'cd /opt/harbor && ./prepare'", "sudo sh -c 'cd /opt/harbor && ./prepare --with-trivy'", "sudo docker compose -f /opt/harbor/docker-compose.yml down",
		"sudo docker compose -f /opt/harbor/docker-compose.yml up -d", "openssl s_client -connect hub.example.test:443 -servername hub.example.test </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 -enddate"}
	has(t, p, append(run, "sudo vernimp-agent allow --path /data/cert --uids 0 --gids 0,10000")...)
	if text := p.Steps[1].Text; !strings.Contains(text, "/data/cert/hub.crt") || !strings.Contains(text, "/data/cert/hub.key") {
		t.Errorf("binding: %s", text)
	}
	for _, s := range p.Steps {
		for _, c := range s.Commands {
			if strings.Contains(c.Command, "allow --container") || strings.Contains(c.Command, "down -v") {
				t.Errorf("command: %s", c.Command)
			}
		}
	}
	p = harbor(func(u *workerchan.LinuxServiceUse) {
		u.Certificate, u.Key, u.Blockers = "/etc/letsencrypt/live/hub.example.test/fullchain.pem", "/etc/letsencrypt/live/hub.example.test/privkey.pem", []string{"container", "acme_client"}
	})
	if p.Directory != "/etc/harbor-tls" || len(p.Steps) != 7 {
		t.Fatalf("files behind certbot: %+v", p)
	}
	has(t, p, append(run, "sudo vernimp-agent allow --path /etc/harbor-tls --uids 0 --gids 0,10000", "sudo grep -nHF -e /etc/letsencrypt/live/hub.example.test/fullchain.pem -e /etc/letsencrypt/live/hub.example.test/privkey.pem -- /opt/harbor/harbor.yml")...)
	for want, change := range map[string]func(*workerchan.LinuxServiceUse){
		"separate file with the key": func(u *workerchan.LinuxServiceUse) { u.Key, u.KeyFile = "", nil },
		"owner and mode":             func(u *workerchan.LinuxServiceUse) { u.KeyFile = nil },
		"place of harbor.yml":        func(u *workerchan.LinuxServiceUse) { u.Config = "" },
	} {
		if p := harbor(change); !strings.Contains(p.Unavailable, want) || len(p.Steps) != 0 {
			t.Errorf("%s: %+v", want, p)
		}
	}
	// A host must not choose the directory of a script that root runs.
	for _, name := range []string{"/var/lib/vernimp-agent/harbor.yml", "/harbor.yml", "/opt/harbor/harbor.yml/harbor.yml"} {
		if p := harbor(func(u *workerchan.LinuxServiceUse) { u.Config = name }); p.Unavailable == "" || len(p.Steps) != 0 {
			t.Errorf("steps for %s: %+v", name, p)
		}
	}
}

// Two instances can read the same files. Each has its own unit, and its
// restart is something the administrator has to accept.
func TestOpenVPNStepsNameTheInstanceAndTheRestart(t *testing.T) {
	t.Parallel()
	instance := func(name string) workerchan.LinuxServiceUse {
		u := use("/etc/ssl/private/vpn.pem", "/etc/ssl/private/vpn.key", "shared_directory", "unit_not_allowed")
		u.Config, u.Unit, u.Kind = "/etc/openvpn/server/"+name+".conf", "openvpn-server@"+name+".service", "unchecked_unit"
		return u
	}
	got := plans(t, service("openvpn", "", instance("tcp"), instance("udp")))
	if len(got) != 2 || got[0].Unit != "openvpn-server@tcp.service" || got[1].Unit != "openvpn-server@udp.service" || got[0].Directory == "" {
		t.Fatalf("plans: %+v", got)
	}
	for i, name := range []string{"tcp", "udp"} {
		p := got[i]
		has(t, p, "sudo systemctl restart -- openvpn-server@"+name+".service", "sudo vernimp-agent allow --service openvpn --unit openvpn-server@"+name+".service --action restart")
		text := ""
		for _, s := range p.Steps {
			text += s.Title + " " + s.Text + "\n"
			for _, c := range s.Commands {
				text += c.Text + "\n"
			}
		}
		if !strings.Contains(text, "ends the connections of all users") || !strings.Contains(text, "VERNIMP cannot see which certificate this service uses") || strings.Contains(text, "has verified the first delivery") {
			t.Errorf("text:\n%s", text)
		}
	}
	// A file name that cannot be the name of an instance has no unit. The unit
	// of the service then belongs to another file.
	odd := instance("tcp")
	odd.Config, odd.Unit, odd.Kind, odd.Blockers = "/etc/openvpn/server/my site.conf", "", "", []string{"shared_directory", "unit_missing"}
	if text := fmt.Sprintf("%+v", plans(t, service("openvpn", "openvpn-server@other.service", odd))); strings.Contains(text, "openvpn-server@") {
		t.Errorf("steps name the unit of another file:\n%s", text)
	}
	keystore := instance("tcp")
	keystore.Layout, keystore.Key, keystore.KeyFile, keystore.Certificate, keystore.Blockers = "pkcs12", "", nil, "/etc/openvpn/server/vpn.p12", []string{"no_live_check"}
	if got := plans(t, service("openvpn", "", keystore)); len(got) != 0 {
		t.Errorf("steps for a file that is only reported: %+v", got)
	}
}

// A running database does not take new paths from its configuration, so the
// move needs a restart, and the steps say what that interrupts.
func TestDatabaseStepsPlanTheRestart(t *testing.T) {
	t.Parallel()
	for unit, client := range map[string]string{"mariadb.service": "sudo mariadb --protocol=socket -u root%s --ssl -e ", "mysqld.service": "sudo mysql --protocol=socket -u root%s --ssl-mode=REQUIRED -e "} {
		u := use("/etc/ssl/private/db.pem", "/etc/ssl/private/db.key", "shared_directory", "unit_not_allowed")
		u.Config, u.Kind = "/etc/mysql/my.cnf", "unchecked_unit"
		p := plans(t, service("mysql", unit, u))[0]
		if !slices.ContainsFunc(p.Steps, func(s Step) bool {
			return s.Undo != nil && strings.Contains(s.Undo.Text, "database administrator") &&
				strings.Contains(s.Undo.Text, "vernimp") && strings.Contains(s.Undo.Text, "root") &&
				strings.Contains(s.Undo.Text, "plugins") && strings.Contains(s.Undo.Text, "last delivery")
		}) {
			t.Errorf("%s: no dedicated account cleanup in Undo", unit)
		}
		if text := fmt.Sprint(p.Steps); !strings.Contains(text, "new files stay in place") || !strings.Contains(text, "Keep the previous renewal") {
			t.Error(text)
		}
		has(t, p, "sudo systemctl restart -- "+unit, "sudo openssl x509 -noout -fingerprint -sha256 -in /etc/mysql-tls/db.pem", "sudo openssl s_client -starttls mysql -unix /run/mysqld/mysqld.sock </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256", "sudo vernimp-agent allow --service mysql --unit "+unit)
		if all := strings.Join(commands(p), "\n"); strings.Contains(all, "systemctl reload") {
			t.Errorf("commands:\n%s", all)
		}
		i := slices.IndexFunc(p.Steps, func(s Step) bool { return s.Title == "Restart the server at a planned time" })
		if i < 0 || !strings.Contains(p.Steps[i].Text, "ends all connections") || !strings.Contains(p.Steps[i].Commands[0].Text, "may read /etc/mysql-tls") ||
			p.Steps[i].Undo == nil || !slices.Contains(p.Steps[i].Undo.Commands, "sudo systemctl restart -- "+unit) {
			t.Errorf("steps: %+v", p.Steps)
		}
		// "active" and two paths do not show that TLS works. The step says when to stop, and what then.
		if all := strings.Join(commands(p), "\n"); !strings.Contains(all, fmt.Sprintf(client, "")) || !strings.Contains(all, fmt.Sprintf(client, " -p")) || !strings.Contains(all, "Ssl_cipher") ||
			!strings.Contains(p.Steps[i].Text, "only if every check below succeeds. Otherwise undo this step") {
			t.Errorf("no proof of TLS: %s\n%s", p.Steps[i].Text, all)
		}
		if all := fmt.Sprintf("%+v", p.Steps); strings.Contains(all, "VERNIMP cannot see which certificate") || strings.Contains(all, "lets it reload") {
			t.Errorf("steps contradict the check of the agent: %s", all)
		}
	}
}

func TestDatabaseRecoveryGuides(t *testing.T) {
	for _, file := range []string{"LINUX-SERVICES.md", "README.md"} {
		raw, err := os.ReadFile("../../docs/agents/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if file == "LINUX-SERVICES.md" {
			if !strings.Contains(string(raw), "dedicated account") || !strings.Contains(string(raw), "shared plugins") {
				t.Error("guide omits cleanup of the dedicated account")
			}
			continue
		}
		_, bullet, _ := strings.Cut(string(raw), "**A failed reload or restart on Linux**")
		bullet, _, _ = strings.Cut(bullet, "\n")
		if !strings.Contains(bullet, "[MySQL and MariaDB](../RUNBOOK.md#check-a-mysql-or-mariadb-binding)") || !strings.Contains(bullet, "no second reload") {
			t.Error("Linux recovery advice promises a second activation for a database")
		}
	}
}

// Harbor and service steps never emit allow or --remove for a directory or unit
// that the host's reported scope already covers.
func TestStepsRespectExistingLinuxGrants(t *testing.T) {
	t.Parallel()
	allText := func(p Plan) string {
		var b strings.Builder
		for _, s := range p.Steps {
			b.WriteString(s.Title + "\n" + s.Text + "\n")
			for _, c := range s.Commands {
				b.WriteString(c.Text + "\n" + c.Command + "\n")
			}
			if s.Undo != nil {
				b.WriteString(s.Undo.Text + "\n" + strings.Join(s.Undo.Commands, "\n") + "\n")
			}
		}
		return b.String()
	}
	harborUse := func(cert, key string, blockers ...string) workerchan.LinuxServiceUse {
		u := use(cert, key, blockers...)
		u.Config, u.Kind, u.Names, u.Port = "/opt/harbor/harbor.yml", "", []string{"hub.example.test"}, 443
		u.KeyFile = owner(0, 10000, "0640")
		return u
	}

	// Recursive ancestor /data covers /data/cert: no allow --path and no --remove.
	rec := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/data"}, Units: []string{}}
	p := plansWithScope(t, rec, service(harborID, "", harborUse("/data/cert/hub.crt", "/data/cert/hub.key", "container")))[0]
	if text := allText(p); strings.Contains(text, "allow --path") || strings.Contains(text, "allow --remove") {
		t.Fatalf("recursive grant still emitted allow/remove:\n%s", text)
	}
	has(t, p, "sudo vernimp-agent status")
	if p.Steps[0].Title != "Check the existing permission" || p.Steps[0].Undo != nil || !strings.Contains(p.Steps[0].Text, "/data/cert") || !strings.Contains(p.Steps[0].Text, "GID 0, 10000") {
		t.Errorf("unexpected Harbor check step: %+v", p.Steps[0])
	}

	// Direct-only parent /data does NOT cover /data/cert: allow --path /data/cert is emitted.
	direct := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/data"}, DirectPaths: []string{"/data"}, Units: []string{}}
	p = plansWithScope(t, direct, service(harborID, "", harborUse("/data/cert/hub.crt", "/data/cert/hub.key", "container", "path_not_allowed")))[0]
	has(t, p, "sudo vernimp-agent allow --path /data/cert --uids 0 --gids 0,10000")

	// Mixed Harbor directories: /data/cert is covered recursively, /srv/harbor-key is not.
	p = plansWithScope(t, rec, service(harborID, "", harborUse("/data/cert/hub.crt", "/srv/harbor-key/hub.key", "container", "path_not_allowed")))[0]
	has(t, p, "sudo vernimp-agent allow --path /srv/harbor-key --uids 0 --gids 0,10000", "sudo vernimp-agent status")
	if text := allText(p); strings.Contains(text, "allow --path /data/cert") || strings.Contains(text, "allow --remove --path /data/cert") {
		t.Fatalf("covered directory got allow/remove:\n%s", text)
	}
	if p.Steps[0].Undo == nil || len(p.Steps[0].Undo.Commands) != 1 || p.Steps[0].Undo.Commands[0] != "sudo vernimp-agent allow --remove --path /srv/harbor-key" {
		t.Errorf("unexpected undo for mixed Harbor dirs: %+v", p.Steps[0].Undo)
	}

	// Containers that share files are judged one by one, in either order: a changed Docker container does not
	// replace the permission of the Quadlet unit, and a changed Quadlet is renewed. What was allowed stays on undo.
	in := func(name, unit, config string, blockers ...string) workerchan.LinuxServiceUse {
		u := use("/etc/letsencrypt/live/web.example.test/fullchain.pem", "/etc/letsencrypt/live/web.example.test/privkey.pem", append(blockers, "acme_client")...)
		u.Container, u.Unit, u.Config, u.Line = name, unit, config, 0
		return u
	}
	const docker, quadlet = "vernimp-container@web.service", "proxy.service"
	both := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{}, Units: []string{quadlet, docker}}
	for _, changed := range []string{docker, quadlet} {
		of := func(unit string) []string {
			if unit == changed {
				return []string{linuxservices.BlockContainerGrant}
			}
			return nil
		}
		uses := []workerchan.LinuxServiceUse{in("web", docker, "/var/lib/docker/containers/ab/config.v2.json", of(docker)...),
			in("proxy", quadlet, "/etc/containers/systemd/proxy.container", of(quadlet)...)}
		for range 2 {
			slices.Reverse(uses)
			p = plansWithScope(t, both, service("containers", "docker.service", uses...))[0]
			has(t, p, "sudo vernimp-agent allow --container web")
			text := allText(p)
			if got := strings.Contains(text, "sudo vernimp-agent allow --quadlet proxy.service"); got != (changed == quadlet) {
				t.Errorf("%s changed, %s first: the Quadlet gets a command: %v", changed, uses[0].Unit, got)
			}
			if strings.Contains(text, "--container web --remove") || strings.Contains(text, "--quadlet proxy.service --remove") {
				t.Errorf("%s changed: undo removes a permission that was there before:\n%s", changed, text)
			}
		}
	}

	// Regular service moving into an already-allowed directory and already-granted unit:
	// neither allow --path nor allow --service nor allow --remove is emitted.
	existing := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/nginx-tls"}, Units: []string{"nginx.service"}}
	ng := use("/etc/ssl/private/site.pem", "/etc/ssl/private/site.key", "shared_directory", "unit_not_allowed")
	p = plansWithScope(t, existing, service("nginx", "nginx.service", ng))[0]
	if text := allText(p); strings.Contains(text, "vernimp-agent allow") {
		t.Fatalf("already-allowed nginx dir and unit emitted allow:\n%s", text)
	}
	has(t, p, "sudo vernimp-agent status")

	// A Java service needs a certain kind of permission, which the report does not show.
	java := use("/etc/tomcat10/server.jks", "", "java_keystore")
	java.Config, java.Layout, java.Kind, java.KeyFile, java.CertFile = "/etc/tomcat10/server.xml", "jks", "", nil, owner(0, 991, "0640")
	p = plansWithScope(t, &linuxbinding.HostScope{Arch: "amd64", Units: []string{"tomcat10.service"}}, service("tomcat", "tomcat10.service", java))[0]
	if text := allText(p); strings.Contains(text, "allow --service tomcat") || !strings.Contains(text, "needs it with --profile pkcs12_unit") || !strings.Contains(text, "an older agent replaces the entry at once") {
		t.Errorf("held Java service:\n%s", text)
	}
}
