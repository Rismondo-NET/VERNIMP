package linuxservices

import (
	"path"
	"slices"
	"strings"
)

// Rule says which settings name a certificate and its companions.
type Rule struct {
	In          []string // names of enclosing groups, * allowed; empty means anywhere
	Cert        []string // setting names or paths; a leading * matches the end of a path
	Key         []string
	Chain       []string
	Names       []string // DNS names next to the certificate, for display
	Port        []string
	Socket      []string // settings that name the local socket of the server, in any group of In
	PortArg     bool     // the port is an argument of the enclosing block
	Skip        []string // a true value here means the certificate is not a server certificate
	Switch      string   // TLS is configured only if this setting is on
	DefaultOn   bool     // the switch is on when absent
	Last        bool     // a repeated setting replaces the earlier one
	DefaultCert string   // used by the service when no certificate is named
	DefaultKey  string
	NoCheck     bool // the usual port does not present this certificate
	// Presents reports from the other settings of the service whether its port
	// presents the certificate. Nil means that it always does.
	Presents func(setting func(string) string) bool
	// Serves reports from the settings of one group whether it configures a
	// server. The certificate of a client is left out. Nil means that it does.
	Serves func(setting func(string) (string, bool)) bool
}

// Fixed is a documented location that needs no configuration entry.
type Fixed struct {
	Cert     string // absolute, or relative to Service.Dir; * allowed
	Key      string // "*.key" replaces the extension; a bare name is a sibling
	Layout   string // set when the file cannot be read as a certificate
	LastOnly bool   // the service uses the last name in sort order
}

// Delivery is how the agent activates new files for a service. Every argument
// is fixed here. Nothing from the console, a lease or a configuration file
// becomes part of a command.
type Delivery struct {
	Kind   string     // binding kind of the agent protocol
	Action string     // reload or restart
	Units  []string   // units the commands are known to fit; empty means all of the row
	Tests  [][]string // the first command whose program and files exist; none means no test exists
	Port   int        // usual direct TLS port, 0 if clients do not start with TLS
	Probe  string     // live check protocol where it is not direct TLS
	// Activate loads new files in place of a systemctl action on the unit, for
	// a package that runs several services in one unit. Loads names that part.
	Activate []string
	Loads    string
	Config   string // main configuration for the HAProxy profile
	// Container says that a delivery restarts one container, never a unit of
	// the row.
	Container bool
	// Confirm is what the action does to the users of the service. If it is set,
	// the administrator has to name the action when allowing the unit.
	Confirm string
	// Local says that the agent loads the files itself through the local socket
	// of the server and checks there which certificate it presents.
	Local string
}

// LocalMySQL loads the files with ALTER INSTANCE RELOAD TLS or FLUSH SSL over
// the socket of MySQL or MariaDB, signed in as the root user of the computer.
const LocalMySQL = "mysql_socket"

// uncheckedUnit is the kind of a delivery that no probe can confirm. The
// service shows its certificate only inside a protocol that needs a secret or
// an account, so a binding ends at "bound".
const uncheckedUnit = "unchecked_unit"

// Unchecked reports whether a delivery is offered although VERNIMP cannot see
// the certificate afterwards.
func (d *Delivery) Unchecked() bool { return d != nil && d.Kind == uncheckedUnit }

// Service is one row of the catalogue.
type Service struct {
	ID, Label string
	Units     []string // systemd units, * allowed
	Configs   []string // main configuration files, * allowed
	Flags     []string // command line flags that name the main configuration
	Args      bool     // certificates can be named on the command line
	Format    format
	// Each says that every main configuration file is a server of its own with
	// its own unit, and UnitOf names that unit.
	Each     bool
	UnitOf   func(config string) string
	Relative string // "config", "file" or an absolute directory for relative paths
	Base     string // setting that names the directory for relative paths
	Defaults map[string]string
	Trim     string // characters in front of a path
	Follow   []string
	Unread   []string // files that also configure TLS and are not read
	Rules    []Rule
	Fixed    []Fixed
	Dir      string
	DirFlags []string
	Extract  func(*scan)
	Delivery *Delivery
	KeyFirst bool   // a combined file must start with the key
	Blocker  string // why the agent never delivers to it, see blockers
	Docs     string // upstream description of the settings
	// Write is how the certificate, key and chain settings are written, with *
	// for the path. It is set only if the service has one spelling for them.
	Write []string
	// StoreType says how the service is told that its keystore is PKCS#12.
	StoreType string
}

const (
	relativeToConfig = "config"
	relativeToFile   = "file"
)

// Blockers a catalogue row can set.
const (
	BlockAdapter    = "separate_adapter" // VERNIMP reaches it through its own connection type
	BlockOwnCA      = "own_ca"           // the service renews certificates from its own CA
	BlockNSS        = "nss_database"
	BlockContainer  = "container"
	BlockActivation = "no_unit_reload" // activation needs a command the agent does not have
	BlockUnit       = "unit_not_supported"
	BlockCheck      = "no_live_check"
)

// Refusal says why the agent offers no delivery to a unit of this service, or
// "" when it does. A delivery that the server cannot check would be rolled
// back, which restarts the service twice. Such a row keeps its commands with
// port 0 and is offered as soon as it gets a check.
func (s *Service) Refusal(unit string) string {
	switch {
	case s.Delivery == nil:
		return s.Blocker
	case s.Delivery.Port == 0 && !s.Delivery.Unchecked():
		return BlockCheck
	case unit != "" && s.Delivery.Container:
		return BlockContainer
	case unit != "" && len(s.Delivery.Units) > 0 && !slices.Contains(s.Delivery.Units, unit):
		return BlockUnit
	}
	return ""
}

// TestCommands lists the commands that test the configuration without starting
// the service, in the order in which the agent looks for them.
func (s *Service) TestCommands() [][]string {
	switch {
	case s.Delivery == nil:
		return nil
	case s.Delivery.Kind == "nginx":
		return [][]string{{"/usr/sbin/nginx", "-t"}}
	case s.Delivery.Kind == "apache":
		return [][]string{{"/usr/sbin/apachectl", "configtest"}}
	case s.Delivery.Kind == "haproxy":
		return [][]string{{"/usr/sbin/haproxy", "-c", "-f", s.Delivery.Config}}
	}
	return s.Delivery.Tests
}

// SettingLine is the line that names path as the certificate (0), the key (1)
// or the chain (2), or "" if the service has several ways to write it.
func (s *Service) SettingLine(role int, path string) string {
	if role >= len(s.Write) {
		return ""
	}
	return strings.Replace(s.Write[role], "*", path, 1)
}

// OnCommandLine reports whether a certificate without a configuration file was
// named on the command line of the unit, not found at a standard location.
func (s *Service) OnCommandLine() bool {
	return s.Args && s.Dir == "" && len(s.Fixed) == 0
}

// DeliveryUnits lists the units, or patterns of units, a delivery can activate.
func (s *Service) DeliveryUnits() []string {
	if s.Delivery != nil && len(s.Delivery.Units) > 0 {
		return s.Delivery.Units
	}
	return s.Units
}

func (s *Service) matches(unit string) bool {
	return slices.ContainsFunc(s.Units, func(pattern string) bool {
		ok, _ := path.Match(pattern, unit)
		return ok
	})
}

func (s *Service) asksFor(name string) bool {
	return slices.ContainsFunc(s.Rules, func(r Rule) bool {
		return slices.Contains(r.Cert, name) || slices.Contains(r.Key, name) || slices.Contains(r.Chain, name)
	})
}

// Lookup returns the catalogue row with this ID.
func Lookup(id string) *Service {
	rows := Catalogue()
	if i := slices.IndexFunc(rows, func(s Service) bool { return s.ID == id }); i >= 0 {
		return &rows[i]
	}
	return nil
}

// Matches reports whether a unit name belongs to the service.
func (s *Service) Matches(unit string) bool { return s.matches(unit) }

func tomlFormat() format {
	return format{syntax: syntaxLines, separator: "=", sections: true, comments: "#", inline: true}
}

func with(f format, includes map[string]include) format {
	f.includes = includes
	return f
}

// pemOrStore covers one TLS layer of Elasticsearch and Kibana style settings.
func pemOrStore(prefix, cert, key string, stores ...string) []Rule {
	rules := []Rule{{Cert: []string{prefix + cert}, Key: []string{prefix + key}}}
	if len(stores) > 0 {
		for i := range stores {
			stores[i] = prefix + stores[i]
		}
		rules = append(rules, Rule{Cert: stores})
	}
	return rules
}

// unchecked marks the certificate for traffic between the nodes of a cluster.
// It is not on the usual port, and the other nodes have to trust it.
func unchecked(rules []Rule) []Rule {
	for i := range rules {
		rules[i].NoCheck = true
	}
	return rules
}

func rules(sets ...[]Rule) []Rule { return slices.Concat(sets...) }

func unitDelivery(action string, port int, tests ...[]string) *Delivery {
	return &Delivery{Kind: "generic_unit", Action: action, Port: port, Tests: tests}
}

// uncheckedDelivery is for a service whose certificate no probe can observe.
func uncheckedDelivery(action string, tests ...[]string) *Delivery {
	return &Delivery{Kind: uncheckedUnit, Action: action, Tests: tests}
}

// openvpnServer follows the directives that make an instance a TLS server.
// "server" and "server-bridge" include tls-server.
func openvpnServer(setting func(string) (string, bool)) bool {
	for _, dashes := range []string{"", "--"} {
		for _, name := range []string{"server", "server-bridge", "tls-server"} {
			if _, ok := setting(dashes + name); ok {
				return true
			}
		}
		if mode, _ := setting(dashes + "mode"); mode == "server" {
			return true
		}
	}
	return false
}

// openvpnUnit names the instance of a configuration file: the units of
// upstream read /etc/openvpn/server, the older template /etc/openvpn.
func openvpnUnit(config string) string {
	name := strings.TrimSuffix(path.Base(config), ".conf")
	if path.Dir(config) == "/etc/openvpn/server" {
		return "openvpn-server@" + name + ".service"
	}
	return "openvpn@" + name + ".service"
}

func dirsrvUnit(config string) string {
	return "dirsrv@" + strings.TrimPrefix(path.Base(path.Dir(config)), "slapd-") + ".service"
}

func confirmed(d *Delivery, effect string) *Delivery {
	d.Confirm = effect
	return d
}

func probed(d *Delivery, protocol string) *Delivery {
	d.Probe = protocol
	return d
}

func only(d *Delivery, units ...string) *Delivery {
	d.Units = units
	return d
}

func command(line string) []string { return strings.Fields(line) }

// zabbix is one of the four Zabbix daemons. Each has its own unit and file.
func zabbix(id, label, daemon, page string, port int, presents func(func(string) string) bool) Service {
	return Service{ID: id, Label: label, Units: []string{id + ".service"}, Configs: []string{"/etc/zabbix/" + daemon + ".conf"},
		Format:   format{syntax: syntaxLines, separator: "=", comments: "#", includes: map[string]include{"include": {optional: true}}},
		Rules:    []Rule{{Cert: []string{"TLSCertFile"}, Key: []string{"TLSKeyFile"}, Port: []string{"ListenPort"}, Last: true, Presents: presents}},
		Delivery: probed(unitDelivery("restart", port), "zabbix_tls"),
		Write:    []string{"TLSCertFile=*", "TLSKeyFile=*"},
		Docs:     "https://www.zabbix.com/documentation/current/en/manual/appendix/config/" + page}
}

// zabbixTrapper: every trapper accepts certificates. A standby node of a
// cluster has none, and which node is active changes at any time.
func zabbixTrapper(setting func(string) string) bool {
	return setting("StartTrappers") != "0" && setting("HANodeName") == ""
}

// zabbixPassive: an agent listens only for passive checks, and it presents its
// certificate only if TLSAccept lists cert.
func zabbixPassive(setting func(string) string) bool {
	return setting("StartAgents") != "0" && setting("Server") != "" &&
		slices.ContainsFunc(strings.Split(setting("TLSAccept"), ","), func(mode string) bool { return strings.TrimSpace(mode) == "cert" })
}

// Catalogue lists every service the Linux agent knows. Locations and settings
// follow the upstream documentation named in Docs and the packages of Debian,
// Ubuntu, RHEL and its rebuilds, and SUSE.
func Catalogue() []Service {
	nginxFormat := format{syntax: syntaxBlocks, comments: "#", includes: map[string]include{"include": {optional: true}}}
	apacheFormat := format{syntax: syntaxApache, expand: expandDefine, includes: map[string]include{"include": {}, "includeoptional": {optional: true}}}
	proftpd := format{syntax: syntaxApache, includes: map[string]include{"include": {optional: true}}}
	hclFormat := format{syntax: syntaxBlocks, newline: true, equals: true, comments: "#", slashes: true}
	yamlFormat := format{syntax: syntaxYAML}
	xmlFormat := format{syntax: syntaxXML}
	iniFormat := format{syntax: syntaxLines, separator: "=", sections: true, comments: "#;"}
	plainFormat := format{syntax: syntaxLines, separator: "=", comments: "#"}
	wordFormat := format{syntax: syntaxLines, separator: " ", comments: "#"}
	nginxLines := []string{"ssl_certificate *;", "ssl_certificate_key *;"}
	nginxRules := []Rule{{Cert: []string{"ssl_certificate"}, Key: []string{"ssl_certificate_key"}, Names: []string{"server_name"}, Port: []string{"listen"}}}
	return []Service{
		// Web servers and proxies.
		{ID: "nginx", Label: "nginx", Units: []string{"nginx.service"}, Configs: []string{"/etc/nginx/nginx.conf"}, Flags: []string{"-c"},
			Format: nginxFormat, Relative: relativeToConfig, Rules: nginxRules,
			Delivery: &Delivery{Kind: "nginx", Action: "reload", Port: 443},
			Write:    nginxLines,
			Docs:     "https://nginx.org/en/docs/http/ngx_http_ssl_module.html"},
		// The nginx profile tests /usr/sbin/nginx. These two have their own
		// program: the unit of openresty-packaging and the Angie documentation.
		{ID: "openresty", Label: "OpenResty", Units: []string{"openresty.service"}, Configs: []string{"/usr/local/openresty/nginx/conf/nginx.conf"}, Flags: []string{"-c"},
			Format: nginxFormat, Relative: relativeToConfig, Rules: nginxRules,
			Delivery: unitDelivery("reload", 443, command("/usr/local/openresty/nginx/sbin/nginx -t")),
			Write:    nginxLines,
			Docs:     "https://github.com/openresty/openresty-packaging/blob/master/deb/openresty/debian/openresty.service"},
		{ID: "angie", Label: "Angie", Units: []string{"angie.service"}, Configs: []string{"/etc/angie/angie.conf"}, Flags: []string{"-c"},
			Format: nginxFormat, Relative: relativeToConfig, Rules: nginxRules,
			Delivery: unitDelivery("reload", 443, command("/usr/sbin/angie -t")),
			Write:    nginxLines,
			Docs:     "https://en.angie.software/angie/docs/configuration/"},
		{ID: "apache", Label: "Apache HTTP Server", Units: []string{"apache2.service", "httpd.service"},
			Configs: []string{"/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf", "/etc/httpd/conf/httpd.conf"}, Flags: []string{"-f"},
			Format: apacheFormat, Relative: relativeToConfig, Base: "ServerRoot",
			Rules: []Rule{{Cert: []string{"SSLCertificateFile"}, Key: []string{"SSLCertificateKeyFile"}, Chain: []string{"SSLCertificateChainFile"},
				Names: []string{"ServerName", "ServerAlias"}, PortArg: true}},
			Delivery: &Delivery{Kind: "apache", Action: "reload", Port: 443},
			Write:    []string{"SSLCertificateFile *", "SSLCertificateKeyFile *", "SSLCertificateChainFile *"},
			Docs:     "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html"},
		{ID: "haproxy", Label: "HAProxy", Units: []string{"haproxy.service", "haproxy@*.service"},
			Configs: []string{"/etc/haproxy/haproxy.cfg"}, Flags: []string{"-f"}, Format: format{syntax: syntaxWords}, Extract: haproxyCertificates,
			// Each haproxy@ instance has a configuration file of its own.
			Delivery: only(&Delivery{Kind: "haproxy", Action: "reload", Port: 443, Config: "/etc/haproxy/haproxy.cfg"}, "haproxy.service"),
			Docs:     "https://docs.haproxy.org/3.0/configuration.html#5.1-crt"},
		{ID: "caddy", Label: "Caddy", Units: []string{"caddy.service", "caddy-api.service"}, Configs: []string{"/etc/caddy/Caddyfile"}, Flags: []string{"--config", "-config"},
			Format:   format{syntax: syntaxBlocks, newline: true, lineBrace: true, comments: "#", relative: true, includes: map[string]include{"import": {}}},
			Relative: relativeToConfig, Extract: caddyCertificates,
			Rules: []Rule{{Cert: []string{"*load_files.certificate"}, Key: []string{"*load_files.key"}}},
			// caddy-api.service has no reload and does not read the Caddyfile.
			Delivery: only(unitDelivery("reload", 443, command("/usr/bin/caddy validate --config /etc/caddy/Caddyfile")), "caddy.service"),
			Docs:     "https://caddyserver.com/docs/caddyfile/directives/tls"},
		{ID: "traefik", Label: "Traefik", Units: []string{"traefik.service"},
			Configs: []string{"/etc/traefik/traefik.yml", "/etc/traefik/traefik.yaml", "/etc/traefik/traefik.toml"}, Flags: []string{"--configFile", "--configfile"},
			Format: yamlFormat, Follow: []string{"providers.file.filename", "providers.file.directory"},
			Rules: []Rule{{Cert: []string{"tls.certificates.certFile", "tls.stores.default.defaultCertificate.certFile"},
				Key: []string{"tls.certificates.keyFile", "tls.stores.default.defaultCertificate.keyFile"}}},
			Extract: traefikResolvers, Delivery: unitDelivery("restart", 443),
			Docs: "https://doc.traefik.io/traefik/https/tls/"},
		{ID: "lighttpd", Label: "lighttpd", Units: []string{"lighttpd.service"}, Configs: []string{"/etc/lighttpd/lighttpd.conf"}, Flags: []string{"-f"},
			Format:   format{syntax: syntaxBlocks, newline: true, equals: true, comments: "#", includes: map[string]include{"include": {}, "include_shell": include{command: true}}},
			Rules:    []Rule{{Cert: []string{"ssl.pemfile"}, Key: []string{"ssl.privkey"}, PortArg: true}},
			Delivery: unitDelivery("restart", 443, command("/usr/sbin/lighttpd -tt -f /etc/lighttpd/lighttpd.conf")),
			Write:    []string{`ssl.pemfile = "*"`, `ssl.privkey = "*"`},
			Docs:     "https://redmine.lighttpd.net/projects/lighttpd/wiki/Docs_SSL"},
		{ID: "envoy", Label: "Envoy", Units: []string{"envoy.service"}, Configs: []string{"/etc/envoy/envoy.yaml", "/etc/envoy/envoy.json"}, Flags: []string{"-c", "--config-path"},
			Format: yamlFormat, Follow: nil,
			Rules: []Rule{{Cert: []string{"*tls_certificates.certificate_chain.filename", "*tls_certificate.certificate_chain.filename"},
				Key: []string{"*tls_certificates.private_key.filename", "*tls_certificate.private_key.filename"}}},
			Extract: envoySecrets, Delivery: unitDelivery("restart", 443, command("/usr/bin/envoy --mode validate -c /etc/envoy/envoy.yaml"),
				command("/usr/bin/envoy --mode validate -c /etc/envoy/envoy.json")),
			Docs: "https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto"},
		{ID: "gitlab", Label: "GitLab (Linux package)", Units: []string{"gitlab-runsvdir.service"}, Configs: []string{"/var/opt/gitlab/nginx/conf/nginx.conf"},
			Format: nginxFormat, Relative: relativeToConfig, Rules: nginxRules,
			// systemd runs the whole package as one unit. The bundled nginx has the
			// certificates of the web interface, the registry, Pages, Mattermost
			// and KAS. This is the command GitLab documents for new files.
			Delivery: &Delivery{Kind: "generic_unit", Action: "reload", Port: 443, Tests: [][]string{command("/opt/gitlab/embedded/sbin/nginx -p /var/opt/gitlab/nginx -t")},
				Activate: command("/opt/gitlab/bin/gitlab-ctl hup nginx"), Loads: "the nginx of GitLab"},
			Docs: "https://docs.gitlab.com/omnibus/settings/ssl/"},
		{ID: "stunnel", Label: "stunnel", Units: []string{"stunnel4.service", "stunnel.service", "stunnel@*.service", "stunnel4@*.service"},
			Configs: []string{"/etc/stunnel/*.conf"}, Format: with(iniFormat, map[string]include{"include": {}}), Relative: relativeToConfig,
			Rules:    []Rule{{Cert: []string{"cert"}, Key: []string{"key"}, Port: []string{"accept"}, Skip: []string{"client"}}},
			Delivery: unitDelivery("restart", 443),
			Write:    []string{"cert = *", "key = *"},
			Docs:     "https://www.stunnel.org/manual.html"},

		// Mail and file transfer.
		{ID: "postfix", Label: "Postfix", Units: []string{"postfix.service", "postfix@*.service"}, Configs: []string{"/etc/postfix/main.cf"},
			Format:   format{syntax: syntaxLines, separator: "=", comments: "#", indent: true, expand: expandSettings},
			KeyFirst: true, Defaults: map[string]string{"config_directory": "/etc/postfix", "data_directory": "/var/lib/postfix"},
			Rules: []Rule{{Cert: []string{"smtpd_tls_cert_file"}, Key: []string{"smtpd_tls_key_file"}, Last: true},
				{Cert: []string{"smtpd_tls_eccert_file"}, Key: []string{"smtpd_tls_eckey_file"}, Last: true}},
			Extract: postfixChainFiles,
			// The SMTP check of the server exists for postfix.service only.
			Delivery: only(probed(unitDelivery("reload", 25, command("/usr/sbin/postfix check")), "smtp_starttls"), "postfix.service"),
			Docs:     "https://www.postfix.org/postconf.5.html#smtpd_tls_cert_file"},
		{ID: "dovecot", Label: "Dovecot", Units: []string{"dovecot.service"}, Configs: []string{"/etc/dovecot/dovecot.conf"}, Flags: []string{"-c"},
			Format: format{syntax: syntaxBlocks, newline: true, equals: true, comments: "#", relative: true,
				includes: map[string]include{"!include": {}, "!include_try": {optional: true}}}, Trim: "<",
			Rules:    []Rule{{Cert: []string{"ssl_cert", "ssl_server_cert_file"}, Key: []string{"ssl_key", "ssl_server_key_file"}, Last: true}},
			Delivery: unitDelivery("reload", 993, command("/usr/bin/doveconf -n"), command("/usr/sbin/dovecot -n")),
			Docs:     "https://doc.dovecot.org/2.3/configuration_manual/dovecot_ssl_configuration/"},
		{ID: "exim", Label: "Exim", Units: []string{"exim4.service", "exim.service"},
			Configs: []string{"/var/lib/exim4/config.autogenerated", "/etc/exim/exim.conf", "/etc/exim4/exim4.conf"}, Flags: []string{"-C"},
			Format: format{syntax: syntaxLines, separator: "=", comments: "#", backslash: true, expand: expandMacros,
				includes: map[string]include{".include": {}, ".include_if_exists": {optional: true}}},
			Rules:    []Rule{{Cert: []string{"tls_certificate"}, Key: []string{"tls_privatekey"}, Last: true}},
			Delivery: unitDelivery("restart", 465, command("/usr/sbin/exim4 -bV"), command("/usr/sbin/exim -bV")),
			Write:    []string{"tls_certificate = *", "tls_privatekey = *"},
			Docs:     "https://www.exim.org/exim-html-current/doc/html/spec_html/ch-encrypted_smtp_connections_using_tlsssl.html"},
		{ID: "cyrus", Label: "Cyrus IMAP", Units: []string{"cyrus-imapd.service", "cyrus-imap.service"}, Configs: []string{"/etc/imapd.conf"},
			Format:   format{syntax: syntaxLines, separator: ":", comments: "#", backslash: true, includes: map[string]include{"@include": {}}},
			Rules:    []Rule{{Cert: []string{"tls_server_cert", "imap_tls_server_cert", "lmtp_tls_server_cert"}, Key: []string{"tls_server_key"}, Last: true}},
			Delivery: unitDelivery("restart", 993),
			Docs:     "https://www.cyrusimap.org/imap/reference/manpages/configs/imapd.conf.html"},
		{ID: "proftpd", Label: "ProFTPD", Units: []string{"proftpd.service"}, Configs: []string{"/etc/proftpd/proftpd.conf", "/etc/proftpd.conf"}, Flags: []string{"-c"},
			Format: proftpd,
			Rules: []Rule{{Cert: []string{"TLSRSACertificateFile"}, Key: []string{"TLSRSACertificateKeyFile"}, Chain: []string{"TLSCertificateChainFile"}, Names: []string{"ServerName"}, PortArg: true},
				{Cert: []string{"TLSECCertificateFile"}, Key: []string{"TLSECCertificateKeyFile"}, Chain: []string{"TLSCertificateChainFile"}, PortArg: true}},
			Delivery: probed(unitDelivery("restart", 21, command("/usr/sbin/proftpd -t")), "ftp_starttls"),
			Docs:     "https://github.com/proftpd/proftpd/blob/master/doc/contrib/mod_tls.html"},
		{ID: "vsftpd", Label: "vsftpd", Units: []string{"vsftpd.service", "vsftpd@*.service"}, Configs: []string{"/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf"},
			Format:   plainFormat,
			Rules:    []Rule{{Cert: []string{"rsa_cert_file"}, Key: []string{"rsa_private_key_file"}, Switch: "ssl_enable", Last: true}},
			Delivery: probed(unitDelivery("restart", 21), "ftp_starttls"),
			Write:    []string{"rsa_cert_file=*", "rsa_private_key_file=*"},
			Docs:     "https://security.appspot.com/vsftpd/vsftpd_conf.html"},

		// Directory and network access.
		{ID: "openldap", Label: "OpenLDAP", Units: []string{"slapd.service", "slapd-ltb.service"},
			Configs: []string{"/etc/ldap/slapd.d/cn=config.ldif", "/etc/openldap/slapd.d/cn=config.ldif", "/etc/ldap/slapd.conf", "/etc/openldap/slapd.conf"},
			Format:  format{syntax: syntaxLines, separator: " ", comments: "#", indent: true, includes: map[string]include{"include": {}}}, Trim: ":",
			Rules:    []Rule{{Cert: []string{"olcTLSCertificateFile:", "TLSCertificateFile"}, Key: []string{"olcTLSCertificateKeyFile:", "TLSCertificateKeyFile"}, Last: true}},
			Delivery: unitDelivery("restart", 636, command("/usr/sbin/slaptest -u")),
			Docs:     "https://www.openldap.org/software/man.cgi?query=slapd-config&format=html"},
		{ID: "389ds", Label: "389 Directory Server", Units: []string{"dirsrv@*.service"}, Blocker: BlockNSS,
			Configs: []string{"/etc/dirsrv/slapd-*/dse.ldif"},
			Format:  format{syntax: syntaxLines, separator: ":", comments: "#", indent: true},
			Each:    true, UnitOf: dirsrvUnit, Extract: dirsrvDatabase,
			Docs: "https://www.port389.org/docs/389ds/howto/howto-ssl.html"},
		{ID: "samba", Label: "Samba AD DC", Units: []string{"samba-ad-dc.service", "samba.service"}, Configs: []string{"/etc/samba/smb.conf"},
			Format: with(iniFormat, map[string]include{"include": {}}), Relative: "/var/lib/samba/private",
			Rules:    []Rule{{In: []string{"global"}, Cert: []string{"tls certfile"}, Key: []string{"tls keyfile"}, Last: true}},
			Extract:  sambaDefault,
			Delivery: unitDelivery("restart", 636, command("/usr/bin/testparm -s")),
			Docs:     "https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html"},
		{ID: "freeradius", Label: "FreeRADIUS", Units: []string{"freeradius.service", "radiusd.service"},
			Configs: []string{"/etc/freeradius/3.0/radiusd.conf", "/etc/freeradius/radiusd.conf", "/etc/raddb/radiusd.conf"},
			Format: format{syntax: syntaxBlocks, newline: true, equals: true, comments: "#", expand: expandSettings,
				includes: map[string]include{"$include": {}, "$-include": {optional: true}}},
			Rules: []Rule{{In: []string{"tls-config", "tls"}, Cert: []string{"certificate_file"}, Key: []string{"private_key_file"}}},
			// -C loads every enabled module, with the certificates, and ends. The
			// upstream units run it before each start as the user of the service.
			// The test does that too, also where the unit of a distribution runs it
			// as root, so that it never loads modules as root.
			// The EAP module ignores a reload.
			Delivery: confirmed(uncheckedDelivery("restart", command("/usr/sbin/runuser -u freerad -- /usr/sbin/freeradius -C -lstdout"),
				command("/usr/sbin/runuser -u radiusd -- /usr/sbin/radiusd -C -lstdout")), "stops sign-ins to the network for a moment"),
			Docs: "https://github.com/FreeRADIUS/freeradius-server/blob/v3.2.x/raddb/mods-available/eap"},
		{ID: "packetfence", Label: "PacketFence", Units: []string{"packetfence-config.service", "packetfence-httpd.admin_dispatcher.service"}, Blocker: BlockAdapter,
			Fixed: []Fixed{{Cert: "/usr/local/pf/conf/ssl/server.pem"}, {Cert: "/usr/local/pf/raddb/certs/server.crt", Key: "server.key"}},
			Docs:  "https://www.packetfence.org/doc/PacketFence_Installation_Guide.html"},
		{ID: "openvpn", Label: "OpenVPN", Units: []string{"openvpn-server@*.service", "openvpn@*.service"},
			Configs: []string{"/etc/openvpn/server/*.conf", "/etc/openvpn/*.conf"},
			Format:  format{syntax: syntaxLines, separator: " ", comments: "#;", inline: true}, Relative: relativeToFile,
			Each: true, UnitOf: openvpnUnit,
			// A file can write an option as on the command line, with two dashes.
			Rules: []Rule{{Cert: []string{"cert", "--cert"}, Key: []string{"key", "--key"}, Chain: []string{"extra-certs", "--extra-certs"}, Last: true, Serves: openvpnServer},
				{Cert: []string{"pkcs12", "--pkcs12"}, Last: true, Serves: openvpnServer}},
			Extract: openvpnNotes,
			// OpenVPN has no command that tests a configuration. SIGHUP closes
			// every connection too, and SIGUSR1 can run without the right to read
			// the key, so only a restart is certain to load new files.
			Delivery: confirmed(uncheckedDelivery("restart"), "ends the connections of all users"),
			Docs:     "https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/"},
		{ID: "strongswan", Label: "strongSwan", Units: []string{"strongswan.service", "strongswan-starter.service", "strongswan-swanctl.service"},
			Configs: []string{"/etc/swanctl/swanctl.conf", "/etc/strongswan/swanctl/swanctl.conf"},
			Format:  format{syntax: syntaxBlocks, newline: true, equals: true, comments: "#", relative: true, includes: map[string]include{"include": {optional: true}}},
			Extract: swanctlCertificates, Unread: []string{"/etc/ipsec.d/certs/*"},
			// The unit loads the credentials and connections with swanctl on a
			// reload and keeps the tunnels. swanctl has no test. It reports a
			// connection it cannot load, but not a certificate or key. The other
			// unit is the older ipsec tool, which does not read swanctl.conf.
			Delivery: only(uncheckedDelivery("reload"), "strongswan.service", "strongswan-swanctl.service"),
			Docs:     "https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html"},
		{ID: "coturn", Label: "coturn", Units: []string{"coturn.service", "turnserver.service"}, Configs: []string{"/etc/turnserver.conf", "/etc/coturn/turnserver.conf"},
			Flags: []string{"-c"}, Args: true, Format: plainFormat,
			Rules:    []Rule{{Cert: []string{"cert", "--cert"}, Key: []string{"pkey", "--pkey"}, Port: []string{"tls-listening-port"}, Last: true}},
			Delivery: unitDelivery("restart", 5349),
			Write:    []string{"cert=*", "pkey=*"},
			Docs:     "https://github.com/coturn/coturn/blob/master/examples/etc/turnserver.conf"},
		{ID: "asterisk", Label: "Asterisk or FreePBX", Units: []string{"asterisk.service", "freepbx.service"},
			Configs:  []string{"/etc/asterisk/pjsip.conf", "/etc/asterisk/http.conf", "/etc/asterisk/sip.conf"},
			Format:   format{syntax: syntaxLines, separator: "=", sections: true, comments: "#;", inline: true, includes: map[string]include{"#include": {}, "#tryinclude": {optional: true}}},
			Rules:    []Rule{{Cert: []string{"cert_file"}, Key: []string{"priv_key_file"}}, {Cert: []string{"tlscertfile"}, Key: []string{"tlsprivatekey"}, Port: []string{"tlsbindaddr"}}},
			Delivery: unitDelivery("restart", 5061),
			Docs:     "https://github.com/asterisk/asterisk/blob/master/configs/samples/pjsip.conf.sample"},
		// cupsd starts TLS by itself when the first byte on port 631 is not the
		// start of an HTTP request: cupsdReadClient in scheduler/client.c, checked
		// for 2.2.6, 2.3.3, 2.4.2 and 2.4.12.
		{ID: "cups", Label: "CUPS", Units: []string{"cups.service"}, Dir: "/etc/cups/ssl", Fixed: []Fixed{{Cert: "*.crt", Key: "*.key"}},
			Delivery: unitDelivery("restart", 631, command("/usr/sbin/cupsd -t")),
			Docs:     "https://www.cups.org/doc/encryption.html"},

		// Databases and message brokers.
		{ID: "postgresql", Label: "PostgreSQL", Units: []string{"postgresql.service", "postgresql@*.service", "postgresql-*.service"},
			Configs: []string{"/etc/postgresql/*/*/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf", "/var/lib/pgsql/*/data/postgresql.conf"},
			Format: format{syntax: syntaxLines, separator: " ", comments: "#", inline: true, relative: true,
				includes: map[string]include{"include": {}, "include_if_exists": {optional: true}, "include_dir": {dir: true, suffix: ".conf"}}},
			Relative: relativeToConfig, Base: "data_directory",
			Rules: []Rule{{Cert: []string{"ssl_cert_file"}, Key: []string{"ssl_key_file"}, Switch: "ssl", Port: []string{"port"}, Last: true,
				DefaultCert: "server.crt", DefaultKey: "server.key"}},
			Delivery: probed(unitDelivery("reload", 5432), "postgresql_starttls"),
			Write:    []string{"ssl_cert_file = '*'", "ssl_key_file = '*'"},
			Docs:     "https://www.postgresql.org/docs/current/ssl-tcp.html"},
		{ID: "mysql", Label: "MySQL or MariaDB", Units: []string{"mysql.service", "mysqld.service", "mariadb.service"}, Configs: []string{"/etc/mysql/my.cnf", "/etc/my.cnf"}, Flags: []string{"--defaults-file"},
			Format: format{syntax: syntaxLines, separator: "=", sections: true, comments: "#;", inline: true, dash: true,
				includes: map[string]include{"!include": {}, "!includedir": {dir: true, suffix: ".cnf"}}},
			Base: "datadir", Relative: "/var/lib/mysql",
			Rules: []Rule{{In: []string{"mysqld", "server", "mariadb", "mariadbd", "mysqld-*", "mariadb-*"}, Cert: []string{"ssl_cert"}, Key: []string{"ssl_key"},
				Socket: []string{"socket"}, Last: true}},
			// A check from the network would count as a connection error and
			// block the address, see LINUX-SERVICES.md. Over the local socket the
			// agent signs in completely, loads the files with the statement of the
			// release and sees the certificate itself. One instance per unit;
			// mysqld@ and mariadb@ are not covered.
			Delivery: &Delivery{Kind: uncheckedUnit, Action: "reload", Local: LocalMySQL},
			Docs:     "https://mariadb.com/docs/server/security/encryption/data-in-transit-encryption/ssltls-system-variables"},
		{ID: "mongodb", Label: "MongoDB", Units: []string{"mongod.service", "mongos.service"}, Configs: []string{"/etc/mongod.conf"}, Flags: []string{"--config", "-f"}, Args: true,
			Format: yamlFormat, Rules: []Rule{{Cert: []string{"net.tls.certificateKeyFile", "net.ssl.PEMKeyFile", "--tlsCertificateKeyFile"}, Last: true}},
			Delivery: unitDelivery("restart", 27017),
			Docs:     "https://www.mongodb.com/docs/manual/tutorial/configure-ssl/"},
		{ID: "redis", Label: "Redis or Valkey", Units: []string{"redis-server.service", "redis.service", "valkey.service", "valkey-server.service", "redis-server@*.service"},
			Configs: []string{"/etc/redis/redis.conf", "/etc/redis.conf", "/etc/valkey/valkey.conf"},
			Format:  with(wordFormat, map[string]include{"include": {}}), Base: "dir",
			Rules:    []Rule{{Cert: []string{"tls-cert-file"}, Key: []string{"tls-key-file"}, Port: []string{"tls-port"}, Last: true}},
			Delivery: unitDelivery("restart", 6379),
			Write:    []string{"tls-cert-file *", "tls-key-file *"},
			Docs:     "https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/"},
		{ID: "rabbitmq", Label: "RabbitMQ", Units: []string{"rabbitmq-server.service"}, Configs: []string{"/etc/rabbitmq/rabbitmq.conf", "/etc/rabbitmq/conf.d/*.conf"},
			Unread: []string{"/etc/rabbitmq/advanced.config", "/etc/rabbitmq/rabbitmq.config"}, Format: plainFormat,
			Rules: []Rule{{Cert: []string{"ssl_options.certfile"}, Key: []string{"ssl_options.keyfile"}, Port: []string{"listeners.ssl.default"}, Last: true},
				{Cert: []string{"management.ssl.certfile"}, Key: []string{"management.ssl.keyfile"}, Port: []string{"management.ssl.port"}, Last: true}},
			Delivery: unitDelivery("restart", 5671),
			Docs:     "https://www.rabbitmq.com/docs/ssl"},
		{ID: "mosquitto", Label: "Mosquitto", Units: []string{"mosquitto.service"}, Configs: []string{"/etc/mosquitto/mosquitto.conf"}, Flags: []string{"-c"},
			Format:   with(wordFormat, map[string]include{"include_dir": {dir: true, suffix: ".conf"}}),
			Rules:    []Rule{{Cert: []string{"certfile"}, Key: []string{"keyfile"}}},
			Delivery: unitDelivery("reload", 8883),
			Write:    []string{"certfile *", "keyfile *"},
			Docs:     "https://mosquitto.org/man/mosquitto-conf-5.html"},
		{ID: "elasticsearch", Label: "Elasticsearch", Units: []string{"elasticsearch.service"}, Configs: []string{"/etc/elasticsearch/elasticsearch.yml"},
			Format: yamlFormat, Relative: relativeToConfig,
			Rules: rules(pemOrStore("xpack.security.http.ssl.", "certificate", "key", "keystore.path"),
				unchecked(pemOrStore("xpack.security.transport.ssl.", "certificate", "key", "keystore.path"))),
			Delivery: unitDelivery("restart", 9200),
			Docs:     "https://www.elastic.co/guide/en/elasticsearch/reference/current/security-settings.html"},
		{ID: "opensearch", Label: "OpenSearch", Units: []string{"opensearch.service"}, Configs: []string{"/etc/opensearch/opensearch.yml"},
			Format: yamlFormat, Relative: relativeToConfig,
			Rules: rules(pemOrStore("plugins.security.ssl.http.", "pemcert_filepath", "pemkey_filepath", "keystore_filepath"),
				unchecked(pemOrStore("plugins.security.ssl.transport.", "pemcert_filepath", "pemkey_filepath", "keystore_filepath"))),
			Delivery:  unitDelivery("restart", 9200),
			StoreType: "Set plugins.security.ssl.http.keystore_type to PKCS12.",
			Docs:      "https://docs.opensearch.org/latest/security/configuration/tls/"},

		// Monitoring, development and applications.
		{ID: "kibana", Label: "Kibana or OpenSearch Dashboards", Units: []string{"kibana.service", "opensearch-dashboards.service"},
			Configs: []string{"/etc/kibana/kibana.yml", "/etc/opensearch-dashboards/opensearch_dashboards.yml"}, Format: yamlFormat, Relative: relativeToConfig,
			Rules:    pemOrStore("server.ssl.", "certificate", "key", "keystore.path"),
			Delivery: unitDelivery("restart", 5601),
			Docs:     "https://www.elastic.co/guide/en/kibana/current/settings.html"},
		{ID: "grafana", Label: "Grafana", Units: []string{"grafana-server.service", "grafana.service"}, Configs: []string{"/etc/grafana/grafana.ini"}, Flags: []string{"--config"},
			Format:   iniFormat,
			Rules:    []Rule{{In: []string{"server"}, Cert: []string{"cert_file"}, Key: []string{"cert_key"}, Port: []string{"http_port"}, Names: []string{"domain"}, Last: true}},
			Delivery: unitDelivery("restart", 3000),
			Write:    []string{"cert_file = *", "cert_key = *"},
			Docs:     "https://grafana.com/docs/grafana/latest/setup-grafana/set-up-https/"},
		{ID: "prometheus", Label: "Prometheus and exporters", Units: []string{"prometheus.service", "prometheus-*.service", "alertmanager.service", "node_exporter.service"},
			Configs: []string{"/etc/prometheus/web.yml", "/etc/prometheus/web-config.yml"}, Flags: []string{"--web.config.file"}, Format: yamlFormat, Relative: relativeToFile,
			Rules: []Rule{{Cert: []string{"tls_server_config.cert_file"}, Key: []string{"tls_server_config.key_file"}}},
			// Alertmanager and every exporter listen on ports of their own.
			Delivery: only(unitDelivery("restart", 9090), "prometheus.service"),
			Docs:     "https://prometheus.io/docs/prometheus/latest/configuration/https/"},
		zabbix("zabbix-server", "Zabbix server", "zabbix_server", "zabbix_server", 10051, zabbixTrapper),
		zabbix("zabbix-proxy", "Zabbix proxy", "zabbix_proxy", "zabbix_proxy", 10051, zabbixTrapper),
		zabbix("zabbix-agent", "Zabbix agent", "zabbix_agentd", "zabbix_agentd", 10050, zabbixPassive),
		zabbix("zabbix-agent2", "Zabbix agent 2", "zabbix_agent2", "zabbix_agent2", 10050, zabbixPassive),
		{ID: "nrpe", Label: "Nagios NRPE", Units: []string{"nagios-nrpe-server.service", "nrpe.service"}, Configs: []string{"/etc/nagios/nrpe.cfg"}, Flags: []string{"-c"},
			Format:   with(plainFormat, map[string]include{"include": {optional: true}, "include_dir": {dir: true, suffix: ".cfg", optional: true}}),
			Rules:    []Rule{{Cert: []string{"ssl_cert_file"}, Key: []string{"ssl_privatekey_file"}, Last: true}},
			Delivery: unitDelivery("restart", 5666),
			Docs:     "https://github.com/NagiosEnterprises/nrpe/blob/master/README.SSL.md"},
		{ID: "icinga2", Label: "Icinga 2", Units: []string{"icinga2.service"}, Blocker: BlockOwnCA, Dir: "/var/lib/icinga2/certs", Fixed: []Fixed{{Cert: "*.crt", Key: "*.key"}},
			Docs: "https://icinga.com/docs/icinga-2/latest/doc/06-distributed-monitoring/"},
		{ID: "graylog", Label: "Graylog", Units: []string{"graylog-server.service"}, Configs: []string{"/etc/graylog/server/server.conf"}, Format: plainFormat,
			Rules:    []Rule{{Cert: []string{"http_tls_cert_file"}, Key: []string{"http_tls_key_file"}, Switch: "http_enable_tls", Port: []string{"http_bind_address"}, Last: true}},
			Delivery: unitDelivery("restart", 9000),
			Write:    []string{"http_tls_cert_file = *", "http_tls_key_file = *"},
			Docs:     "https://github.com/Graylog2/graylog2-server/blob/master/misc/graylog.conf"},
		{ID: "gitea", Label: "Gitea or Forgejo", Units: []string{"gitea.service", "forgejo.service"}, Configs: []string{"/etc/gitea/app.ini", "/etc/forgejo/app.ini"}, Flags: []string{"--config", "-c"},
			Format:   iniFormat,
			Rules:    []Rule{{In: []string{"server"}, Cert: []string{"CERT_FILE"}, Key: []string{"KEY_FILE"}, Names: []string{"DOMAIN"}, Port: []string{"HTTP_PORT"}, Last: true}},
			Delivery: unitDelivery("restart", 3000),
			Write:    []string{"CERT_FILE = *", "KEY_FILE = *"},
			Docs:     "https://docs.gitea.com/administration/https-setup"},
		{ID: "jenkins", Label: "Jenkins", Units: []string{"jenkins.service"}, Args: true, Extract: jenkinsStore,
			Rules:    []Rule{{Cert: []string{"--httpsCertificate"}, Key: []string{"--httpsPrivateKey"}, Last: true}, {Cert: []string{"--httpsKeyStore"}, Last: true}},
			Delivery: unitDelivery("restart", 8443),
			Docs:     "https://github.com/jenkinsci/packaging/blob/master/systemd/jenkins.service"},
		{ID: "tomcat", Label: "Apache Tomcat", Units: []string{"tomcat.service", "tomcat[0-9]*.service"},
			Configs: []string{"/etc/tomcat*/server.xml", "/opt/tomcat*/conf/server.xml", "/usr/share/tomcat*/conf/server.xml"}, Format: xmlFormat,
			Rules: []Rule{{Cert: []string{"certificateFile", "SSLCertificateFile"}, Key: []string{"certificateKeyFile", "SSLCertificateKeyFile"}, Chain: []string{"certificateChainFile"}, Port: []string{"port"}},
				{Cert: []string{"certificateKeystoreFile", "keystoreFile"}, Port: []string{"port"}}},
			Delivery:  unitDelivery("restart", 8443),
			StoreType: `Set certificateKeystoreType="PKCS12" on the Certificate element. If the Connector names the keystore with keystoreFile, set keystoreType="PKCS12" there.`,
			Docs:      "https://tomcat.apache.org/tomcat-10.1-doc/config/http.html"},
		{ID: "jetty", Label: "Jetty", Units: []string{"jetty.service", "jetty[0-9]*.service"}, Configs: []string{"/etc/jetty*/start.d/ssl.ini", "/etc/jetty*/start.ini"}, Format: plainFormat, Relative: "",
			Rules:     []Rule{{Cert: []string{"jetty.sslContext.keyStorePath"}, Port: []string{"jetty.ssl.port"}, Last: true}},
			Delivery:  unitDelivery("restart", 8443),
			StoreType: "Set jetty.sslContext.keyStoreType=PKCS12.",
			Docs:      "https://jetty.org/docs/jetty/12/operations-guide/modules/standard.html"},
		{ID: "wildfly", Label: "WildFly", Units: []string{"wildfly.service", "jboss-eap*.service"}, Configs: []string{"/opt/wildfly/standalone/configuration/standalone.xml", "/etc/wildfly/standalone.xml"},
			Format: xmlFormat, Extract: wildflyStores, Delivery: unitDelivery("restart", 8443),
			StoreType: `Set <implementation type="PKCS12"/> in the key-store element. Stop WildFly before you edit the file, because the running server can overwrite it.`,
			Docs:      "https://docs.wildfly.org/34/WildFly_Elytron_Security.html"},
		{ID: "keycloak", Label: "Keycloak", Units: []string{"keycloak.service"}, Configs: []string{"/opt/keycloak/conf/keycloak.conf", "/etc/keycloak/keycloak.conf"}, Args: true, Format: plainFormat, Relative: "",
			Rules: []Rule{{Cert: []string{"https-certificate-file", "--https-certificate-file"}, Key: []string{"https-certificate-key-file", "--https-certificate-key-file"}, Names: []string{"hostname"}, Port: []string{"https-port"}, Last: true},
				{Cert: []string{"https-key-store-file", "--https-key-store-file"}, Port: []string{"https-port"}, Last: true}},
			Delivery:  unitDelivery("restart", 8443),
			StoreType: "Keycloak takes the type from the extension .p12. If https-key-store-type is set, change it to PKCS12.",
			Docs:      "https://www.keycloak.org/server/enabletls"},
		{ID: "vault", Label: "HashiCorp Vault or OpenBao", Units: []string{"vault.service", "openbao.service"}, Configs: []string{"/etc/vault.d/*.hcl", "/etc/openbao/*.hcl"}, Flags: []string{"-config"}, Format: hclFormat,
			Rules:    []Rule{{In: []string{"listener"}, Cert: []string{"tls_cert_file"}, Key: []string{"tls_key_file"}, Port: []string{"address"}, Skip: []string{"tls_disable"}}},
			Delivery: unitDelivery("reload", 8200),
			Docs:     "https://developer.hashicorp.com/vault/docs/configuration/listener/tcp"},
		{ID: "minio", Label: "MinIO", Units: []string{"minio.service"}, Dir: "/home/minio-user/.minio/certs", DirFlags: []string{"--certs-dir", "-S"},
			Fixed:    []Fixed{{Cert: "public.crt", Key: "private.key"}, {Cert: "*/public.crt", Key: "private.key"}},
			Delivery: unitDelivery("restart", 9000),
			Docs:     "https://min.io/docs/minio/linux/operations/network-encryption.html"},
		{ID: "registry", Label: "Container registry", Units: []string{"docker-registry.service", "docker-distribution.service"},
			Configs: []string{"/etc/docker/registry/config.yml", "/etc/docker-distribution/registry/config.yml"}, Format: yamlFormat,
			Rules:    []Rule{{Cert: []string{"http.tls.certificate"}, Key: []string{"http.tls.key"}, Port: []string{"http.addr"}}},
			Delivery: unitDelivery("restart", 5000),
			Docs:     "https://distribution.github.io/distribution/about/configuration/"},
		{ID: "docker", Label: "Docker Engine API", Units: []string{"docker.service"}, Configs: []string{"/etc/docker/daemon.json"}, Args: true, Format: yamlFormat,
			Rules:    []Rule{{Cert: []string{"tlscert", "--tlscert"}, Key: []string{"tlskey", "--tlskey"}, Last: true}},
			Delivery: unitDelivery("restart", 2376),
			Docs:     "https://docs.docker.com/engine/security/protect-access/"},
		{ID: "harbor", Label: "Harbor", Configs: []string{"/opt/harbor/harbor.yml"}, Format: yamlFormat, Blocker: BlockContainer,
			Rules: []Rule{{Cert: []string{"https.certificate"}, Key: []string{"https.private_key"}, Names: []string{"hostname"}, Port: []string{"https.port"}}},
			Docs:  "https://goharbor.io/docs/latest/install-config/configure-https/"},
		{ID: "cockpit", Label: "Cockpit", Units: []string{"cockpit.service"}, Dir: "/etc/cockpit/ws-certs.d", Fixed: []Fixed{{Cert: "*.c[er]*rt", Key: "*.key", LastOnly: true}},
			// The unit starts on demand and stops when idle, so "is running" is no
			// test, and its own test program has no common path.
			Blocker: BlockUnit,
			Docs:    "https://manpages.debian.org/bookworm/cockpit-ws/cockpit-tls.8.en.html"},
		{ID: "webmin", Label: "Webmin", Units: []string{"webmin.service"}, Configs: []string{"/etc/webmin/miniserv.conf"}, Format: plainFormat,
			Extract:  miniservCertificate,
			Delivery: unitDelivery("restart", 10000),
			Docs:     "https://webmin.com/docs/modules/webmin-configuration/"},
		{ID: "usermin", Label: "Usermin", Units: []string{"usermin.service"}, Configs: []string{"/etc/usermin/miniserv.conf"}, Format: plainFormat,
			Extract:  miniservCertificate,
			Delivery: unitDelivery("restart", 20000),
			Docs:     "https://webmin.com/docs/modules/usermin-configuration/"},
		{ID: "unifi", Label: "UniFi Network", Units: []string{"unifi.service"}, Fixed: []Fixed{{Cert: "/usr/lib/unifi/data/keystore"}, {Cert: "/var/lib/unifi/keystore"}},
			Delivery: unitDelivery("restart", 8443),
			Docs:     "https://help.ui.com/hc/en-us/articles/212500127"},
		{ID: "proxmox", Label: "Proxmox VE", Units: []string{"pveproxy.service"}, Blocker: BlockAdapter,
			Fixed: []Fixed{{Cert: "/etc/pve/local/pveproxy-ssl.pem", Key: "pveproxy-ssl.key"}, {Cert: "/etc/pve/local/pve-ssl.pem", Key: "pve-ssl.key"}},
			Docs:  "https://pve.proxmox.com/wiki/Certificate_Management"},
		{ID: "containers", Label: "Containers", Units: []string{"docker.service", "podman.service"}, Extract: containerMounts,
			Delivery: &Delivery{Kind: "generic_unit", Action: "restart", Port: 443, Container: true},
			Docs:     "https://docs.docker.com/engine/storage/bind-mounts/"},
	}
}
