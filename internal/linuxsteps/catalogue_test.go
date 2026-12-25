package linuxsteps

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The report comes from a host. Whatever a valid one says, the generator must
// not panic, and every file it creates must be used by the configuration step.
func TestEveryValidReportGetsCompleteSteps(t *testing.T) {
	t.Parallel()
	concrete := strings.NewReplacer("[0-9]", "9", "[er]", "e", "*", "x")
	reports, planned := 0, map[string]bool{}
	for _, s := range linuxservices.Catalogue() {
		units := append([]string{""}, s.Units...)
		configs := append([]string{""}, s.Configs...)
		if s.ID == gitlabID {
			configs = append(configs, "/var/opt/gitlab/nginx/conf/gitlab-http.conf", "/var/opt/gitlab/nginx/conf/service_conf/registry.conf")
		}
		for _, unit := range units {
			for _, config := range configs {
				for _, layout := range []string{"separate", "combined", "pkcs12", "jks", "nss", "unknown"} {
					for _, key := range []string{"", "/srv/a/site.key", "/srv/a/site.pem", "/srv/a/site.pem.key"} {
						for _, chain := range []string{"", "/srv/a/chain.pem", "/srv/a/site.pem", "/srv/a/site.key"} {
							u := workerchan.LinuxServiceUse{Config: concrete.Replace(config), Line: 3, Layout: layout, State: "read", Certificate: "/srv/a/site.pem",
								Key: key, Chain: chain, CertFile: owner(0, 0, "0644"), KeyFile: owner(0, 7, "0640"), Blockers: []string{"symbolic_link", "java_keystore"}}
							report := &workerchan.LinuxServices{Status: "read", Services: []workerchan.LinuxService{service(s.ID, concrete.Replace(unit), u)}}
							if !report.Valid() {
								t.Fatalf("the test report is not valid: %+v", report)
							}
							reports++
							if s.ID == "containers" {
								report.Services[0].Uses[0].Container, report.Services[0].Uses[0].Unit = "web", "vernimp-container@web.service"
								if unit == "podman.service" {
									report.Services[0].Uses[0].Config, report.Services[0].Uses[0].Unit = "/etc/containers/systemd/web.container", "web.service"
								}
								if !report.Valid() {
									t.Fatalf("the test report is not valid: %+v", report)
								}
							}
							name := fmt.Sprintf("%s unit %q config %q layout %s key %q chain %q", s.ID, unit, u.Config, layout, key, chain)
							for _, p := range Build(workerchan.InventoryResult{LinuxServices: report}, nil) {
								if (p.Unavailable == "") != (len(p.Steps) > 0) {
									t.Errorf("%s: %+v", name, p)
								}
								if len(p.Steps) > 0 {
									planned[s.ID] = true
									checkCreatedFiles(t, name, p, u)
								}
							}
						}
					}
				}
			}
		}
		if refused := s.Refusal("") != "" && s.ID != harborID || s.ID == "cups" || s.ID == "unifi" || s.ID == "minio" || s.ID == strongswanID; planned[s.ID] == refused {
			t.Errorf("%s: steps were written: %t", s.ID, planned[s.ID])
		}
	}
	if reports < 15000 {
		t.Errorf("only %d reports", reports)
	}
}

// checkCreatedFiles compares the files the steps create with the configuration
// step, and the paths in the report with both.
func checkCreatedFiles(t *testing.T, name string, p Plan, u workerchan.LinuxServiceUse) {
	t.Helper()
	at := slices.IndexFunc(p.Steps, func(s Step) bool {
		return s.Title == "Change the service configuration" || s.Title == "Mount the new files in place of the current ones"
	})
	if at < 0 {
		t.Errorf("%s: no configuration step", name)
		return
	}
	step, used := p.Steps[at], ""
	for _, l := range step.Lines {
		used += l.New + "\n"
	}
	for _, c := range step.Commands {
		used += c.Command + "\n"
	}
	copied := map[string]string{}
	for _, s := range p.Steps[:at] {
		for _, c := range s.Commands {
			args, _ := words(strings.ReplaceAll(c.Command, " && ", " "))
			if i := slices.Index(args, "install"); i > 0 && !slices.Contains(args, "-d") {
				from, to := args[slices.Index(args, "--")+1], args[slices.Index(args, "--")+2]
				copied[from] = to
				byName := p.Service == "haproxy" && strings.HasSuffix(to, ".pem.key") && strings.Contains(step.Text, "finds the key by its name")
				if path.Dir(to) != p.Directory || !strings.Contains(used, to+"\n") && !byName {
					t.Errorf("%s: %s is created and not configured:\n%s", name, to, used)
				}
				// The name of a public file must not hide a key.
				if from == u.Key && strings.Contains(c.Command, "-m 0644") {
					t.Errorf("%s: the key becomes readable for everybody: %s", name, c.Command)
				}
			}
		}
	}
	if len(copied) == 0 {
		t.Errorf("%s: no file is created", name)
	}
	if p.Convert {
		return
	}
	for _, from := range []string{u.Certificate, u.Key, u.Chain} {
		if from != "" && copied[from] == "" {
			t.Errorf("%s: %s is not copied", name, from)
		}
	}
}

func TestOpenLDAPDatabaseWithOneFile(t *testing.T) {
	t.Parallel()
	const config = "/etc/openldap/slapd.d/cn=config.ldif"
	one := workerchan.LinuxServiceUse{Config: config, Line: 9, Layout: "combined", State: "read", Certificate: "/etc/ssl/ldap.pem",
		CertFile: owner(0, 55, "0640"), Blockers: []string{"shared_directory"}}
	old := one
	old.Config = "/etc/openldap/slapd.conf"
	// slapd reads cn=config first, whatever the order in the report.
	for _, uses := range [][]workerchan.LinuxServiceUse{{one}, {one, old}, {old, one}} {
		p := plans(t, service("openldap", "slapd.service", uses...))[0]
		step := p.Steps[2]
		if len(step.Commands) != 1 || step.Undo == nil || len(step.Undo.Commands) != 1 || len(step.Lines) != 0 {
			t.Fatalf("step: %+v", step)
		}
		if got := step.Commands[0].Command; got != ldapModify("/etc/openldap-tls/ldap.pem", "/etc/openldap-tls/ldap.pem") {
			t.Errorf("command:\n%s", got)
		}
		if got := step.Undo.Commands[0]; got != ldapModify("/etc/ssl/ldap.pem", "/etc/ssl/ldap.pem") {
			t.Errorf("undo:\n%s", got)
		}
		if !strings.Contains(step.Text, "both settings name it") || strings.Contains(step.Text, "slapd.conf names") != (len(uses) == 2) {
			t.Errorf("text: %s", step.Text)
		}
		has(t, p, "sudo test '!' -e /etc/openldap-tls/ldap.pem && sudo install -o 0 -g 55 -m 0640 -- /etc/ssl/ldap.pem /etc/openldap-tls/ldap.pem")
	}
	for want, change := range map[string]func(*workerchan.LinuxServiceUse){
		"reads PEM files": func(u *workerchan.LinuxServiceUse) { u.Layout = "pkcs12" },
		"file is a keys":  func(u *workerchan.LinuxServiceUse) { u.Layout = "jks" },
		"for the chain": func(u *workerchan.LinuxServiceUse) {
			u.Layout, u.Key, u.KeyFile, u.Chain = "separate", "/etc/ssl/ldap.key", owner(0, 0, "0600"), "/etc/ssl/chain.pem"
		},
	} {
		u := one
		change(&u)
		if p := plans(t, service("openldap", "slapd.service", u))[0]; !strings.Contains(p.Unavailable, want) || len(p.Steps) != 0 {
			t.Errorf("%s: %+v", want, p)
		}
	}
}

// The reported nginx files of GitLab are generated, so the change belongs in
// gitlab.rb, and nothing may act on the unit of the whole package.
func TestGitLabChangesItsOwnConfiguration(t *testing.T) {
	t.Parallel()
	const conf = "/var/opt/gitlab/nginx/conf/"
	for config, setting := range map[string]string{
		"gitlab-http.conf": "nginx", "service_conf/gitlab-rails.conf": "nginx", "service_conf/rails.conf": "nginx", "gitlab-registry.conf": "registry_nginx", "service_conf/registry.conf": "registry_nginx",
		"gitlab-pages.conf": "pages_nginx", "gitlab-mattermost-http.conf": "mattermost_nginx", "service_conf/kas.conf": "gitlab_kas_nginx",
	} {
		u := use("/etc/letsencrypt/live/git.example.test/fullchain.pem", "/etc/letsencrypt/live/git.example.test/privkey.pem", "acme_client", "unit_not_allowed")
		u.Config = conf + config
		p := plans(t, service("gitlab", "gitlab-runsvdir.service", u))[0]
		if len(p.Steps) == 0 {
			t.Fatalf("%s: %s", config, p.Unavailable)
		}
		change := p.Steps[2]
		if len(change.Lines) != 2 || change.Lines[0].File != gitlabFile || change.Lines[0].Written != setting+`['ssl_certificate'] = "/etc/gitlab-tls/git.example.test.pem"` ||
			change.Lines[1].Written != setting+`['ssl_certificate_key'] = "/etc/gitlab-tls/git.example.test.key"` {
			t.Errorf("%s: %+v", config, change.Lines)
		}
		has(t, p, "sudo gitlab-ctl reconfigure", "sudo /opt/gitlab/embedded/sbin/nginx -p /var/opt/gitlab/nginx -t", "sudo /opt/gitlab/bin/gitlab-ctl hup nginx",
			"sudo vernimp-agent allow --service gitlab --unit gitlab-runsvdir.service")
		if change.Undo == nil || !slices.Equal(change.Undo.Commands, []string{"sudo cp -- /root/before-vernimp_etc_gitlab_gitlab.rb /etc/gitlab/gitlab.rb"}) {
			t.Errorf("%s: undo %+v", config, change.Undo)
		}
		for _, s := range p.Steps {
			for _, c := range s.Commands {
				if strings.Contains(c.Command, "systemctl") || strings.Contains(c.Command, conf+config) {
					t.Errorf("%s: %s", config, c.Command)
				}
			}
			if strings.Contains(s.Text, "reload gitlab-runsvdir.service") {
				t.Errorf("the text names the whole package: %s", s.Text)
			}
		}
	}
	for want, change := range map[string]func(*workerchan.LinuxServiceUse){
		"does not generate": func(u *workerchan.LinuxServiceUse) { u.Config = "/etc/gitlab/custom/extra.conf" },
		"one PEM file":      func(u *workerchan.LinuxServiceUse) { u.Chain = "/etc/ssl/chain.pem" },
	} {
		u := use("/etc/ssl/a.pem", "/etc/ssl/a.key", "shared_directory")
		u.Config = conf + "gitlab-http.conf"
		change(&u)
		if p := plans(t, service("gitlab", "gitlab-runsvdir.service", u))[0]; !strings.Contains(p.Unavailable, want) || len(p.Steps) != 0 {
			t.Errorf("%s: %+v", want, p)
		}
	}
}

// A key named after the certificate still has its own setting in nginx.
func TestKeyNamedAfterTheCertificate(t *testing.T) {
	t.Parallel()
	u := use("/etc/ssl/site.pem", "/etc/ssl/site.pem.key", "shared_directory")
	lines := plans(t, service("nginx", "nginx.service", u))[0].Steps[2].Lines
	if len(lines) != 2 || lines[1].Written != "ssl_certificate_key /etc/nginx-tls/site.key;" {
		t.Errorf("lines: %+v", lines)
	}
}
