package linuxservices

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// Every fixture is invented and follows the upstream documentation that the
// catalogue row names in Docs. "@cert:NAME" and "@key:NAME" contents stand for
// a certificate and a key generated for the test.
type fixture struct {
	id    string
	name  string
	files map[string]string
	units []Unit
	want  []want
	notes []string
}

type want struct {
	cert, key, chain, layout, state string
	leaf                            string // name of the generated certificate
	dns                             string
	port                            int
	unit                            string
}

type issued struct{ cert, key []byte }

type maker struct {
	t    *testing.T
	made map[string]issued
}

func (m *maker) get(name string) issued {
	m.t.Helper()
	if x, ok := m.made[name]; ok {
		return x
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		m.t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(int64(len(m.made) + 1)), Subject: pkix.Name{CommonName: name + ".example.test"},
		DNSNames: []string{name + ".example.test"}, NotBefore: time.Unix(1790000000, 0), NotAfter: time.Unix(1800000000, 0),
		IsCA: name == "ca", BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		m.t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		m.t.Fatal(err)
	}
	x := issued{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})}
	m.made[name] = x
	return x
}

func (m *maker) content(text string) []byte {
	var out []byte
	for part := range strings.SplitSeq(text, "+") {
		kind, name, ok := strings.Cut(part, ":")
		switch {
		case ok && kind == "@cert":
			out = append(out, m.get(name).cert...)
		case ok && kind == "@key":
			out = append(out, m.get(name).key...)
		case ok && kind == "@jks":
			out = append(out, jksFile(m.t, m.get(name))...)
		case ok && kind == "@der":
			block, _ := pem.Decode(m.get(name).cert)
			out = append(out, block.Bytes...)
		default:
			return []byte(text)
		}
	}
	return out
}

// jksFile writes the documented keystore layout around a stand-in for the
// protected key.
func jksFile(t *testing.T, x issued) []byte {
	t.Helper()
	block, _ := pem.Decode(x.cert)
	var b bytes.Buffer
	put := func(v any) {
		if err := binary.Write(&b, binary.BigEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	text := func(s string) { put(uint16(len(s))); b.WriteString(s) }
	put(uint32(jksMagic))
	put(uint32(2))
	put(uint32(1))
	put(uint32(1))
	text("server")
	put(uint64(0))
	put(uint32(len(protectedStandIn)))
	b.WriteString(protectedStandIn)
	put(uint32(1))
	text("X.509")
	put(uint32(len(block.Bytes)))
	b.Write(block.Bytes)
	b.Write(make([]byte, 20))
	return b.Bytes()
}

const protectedStandIn = "protected key bytes that must never be read"

func hostRoot(t *testing.T, m *maker, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, m.content(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const (
	c1 = "/etc/tls-example/a.crt"
	k1 = "/etc/tls-example/a.key"
	c2 = "/etc/tls-example/b.crt"
	k2 = "/etc/tls-example/b.key"
	p1 = "/etc/tls-example/a.pem"
)

// pair is the certificate material most fixtures share.
func pair(files map[string]string) map[string]string {
	for name, text := range map[string]string{c1: "@cert:a", k1: "@key:a", c2: "@cert:b", k2: "@key:b", p1: "@cert:a+@key:a"} {
		if _, ok := files[name]; !ok {
			files[name] = text
		}
	}
	return files
}

var separate = want{cert: c1, key: k1, layout: LayoutPEM, state: StateRead, leaf: "a"}

func at(w want, dns string, port int) want { w.dns, w.port = dns, port; return w }

var fixtures = []fixture{
	{id: "nginx", name: "includes, quoting, inheritance and variables", files: map[string]string{
		"/etc/nginx/nginx.conf": "user www; # comment ; {\nhttp {\n  include conf.d/*.conf;\n  include missing/*.conf;\n" +
			"  ssl_certificate_key /etc/tls-example/a.key;\n  map $a $b { default \"x;y{\"; }\n  content_by_lua_block { if a then return \"}\" end }\n}\n",
		"/etc/nginx/conf.d/a.conf": "server {\n listen 192.0.2.1:8443 ssl;\n server_name www.example.test\n  *.example.test;\n ssl_certificate '/etc/tls-example/a.crt';\n}\n",
		"/etc/nginx/conf.d/b.conf": "server { ssl_certificate \"../tls-example/b.crt\"; ssl_certificate_key ../tls-example/b.key; }\n" +
			"server { ssl_certificate /etc/tls/$ssl_server_name.crt; ssl_certificate_key /etc/tls/$ssl_server_name.key; }",
	}, want: []want{at(separate, "www.example.test", 8443), {cert: c2, key: k2, layout: LayoutPEM, state: StateRead, leaf: "b"}, {layout: LayoutUnknown, state: StateUnresolved}},
		notes: []string{ReasonVariable}},
	{id: "nginx", name: "RSA and ECDSA pairs", files: map[string]string{
		"/etc/nginx/nginx.conf": "http { server { ssl_certificate /etc/tls-example/a.crt; ssl_certificate_key /etc/tls-example/a.key;\n" +
			"ssl_certificate /etc/tls-example/b.crt; ssl_certificate_key /etc/tls-example/b.key; } }"},
		want: []want{separate, {cert: c2, key: k2, layout: LayoutPEM, state: StateRead, leaf: "b"}}},
	{id: "nginx", name: "configuration named by the running process", files: map[string]string{
		"/proc/41/cmdline": "nginx: master process\x00/usr/sbin/nginx\x00-c\x00/srv/web/nginx.conf\x00", "/etc/nginx/nginx.conf": "http { server { ssl_certificate /none.crt; } }",
		"/srv/web/nginx.conf": "http { server { ssl_certificate /etc/tls-example/a.crt; ssl_certificate_key /etc/tls-example/a.key; } }"},
		units: []Unit{{Name: "nginx.service", Running: true, PID: 41}}, want: []want{separate}},
	{id: "nginx", name: "unclosed block", files: map[string]string{"/etc/nginx/nginx.conf": "http { server { ssl_certificate /etc/tls-example/a.crt; ssl_certificate_key /etc/tls-example/a.key;"},
		want: []want{separate}, notes: []string{ReasonSyntax}},
	{id: "openresty", name: "packaged location", files: map[string]string{
		"/usr/local/openresty/nginx/conf/nginx.conf": "http { server { listen 443 ssl; ssl_certificate file:///etc/tls-example/a.crt; ssl_certificate_key /etc/tls-example/a.key; } }"},
		want: []want{at(separate, "", 443)}},
	{id: "angie", name: "packaged location", files: map[string]string{
		"/etc/angie/angie.conf": "http { server { ssl_certificate /etc/tls-example/a.crt; ssl_certificate_key /etc/tls-example/a.key; } }"}, want: []want{separate}},
	{id: "apache", name: "Define, ServerRoot, chain and optional include", files: map[string]string{
		"/etc/httpd/conf/httpd.conf": "ServerRoot \"/etc/httpd\"\nDefine TLSDIR /etc/tls-example\nInclude conf.modules.d/*.conf\nIncludeOptional conf.d/*.conf\n",
		"/etc/httpd/conf.d/ssl.conf": "<IfModule ssl_module>\n<VirtualHost _default_:443>\n ServerName shop.example.test\n SSLCertificateFile \\\n   ${TLSDIR}/a.crt\n" +
			" SSLCertificateKeyFile \"${TLSDIR}/a.key\"\n SSLCertificateChainFile ${TLSDIR}/chain.crt\n</VirtualHost>\n</IfModule>\n",
		"/etc/tls-example/chain.crt": "@cert:ca"},
		want: []want{{cert: c1, key: k1, chain: "/etc/tls-example/chain.crt", layout: LayoutPEM, state: StateRead, leaf: "a", dns: "shop.example.test", port: 443}}},
	{id: "apache", name: "macro argument", files: map[string]string{
		"/etc/apache2/apache2.conf": "<Macro site $name>\nSSLCertificateFile /etc/tls/$name.crt\n</Macro>\n"},
		want: []want{{layout: LayoutUnknown, state: StateUnresolved}}, notes: []string{ReasonVariable}},
	{id: "haproxy", name: "combined, directory, crt-list and crt-store", files: map[string]string{
		"/etc/haproxy/haproxy.cfg": "global\n  crt-base /etc/tls-example\ndefaults\n  mode http\ncrt-store web\n  load crt \"a.crt\" key \"/etc/tls-example/a.key\" alias \"x\"\n" +
			"frontend public\n  bind :443 ssl crt a.pem alpn h2 # crt no.pem\n  bind :8443 ssl crt /etc/haproxy/certs/\n  bind :9443 ssl crt-list /etc/haproxy/list.txt\n" +
			"backend app\n  server s1 192.0.2.7:443 ssl crt /etc/haproxy/client.pem\n",
		"/etc/haproxy/certs/site.pem": "@cert:b+@key:b", "/etc/haproxy/certs/site.pem.ocsp": "x", "/etc/haproxy/list.txt": "# list\n/etc/haproxy/other.pem [alpn h2] api.example.test !x\n",
		"/etc/haproxy/other.pem": "@key:c+@cert:c"},
		want: []want{separate, {cert: p1, layout: LayoutCombined, state: StateRead, leaf: "a", port: 443},
			{cert: "/etc/haproxy/certs/site.pem", layout: LayoutCombined, state: StateRead, leaf: "b", port: 8443},
			{cert: "/etc/haproxy/other.pem", layout: LayoutCombined, state: StateRead, leaf: "c", dns: "api.example.test", port: 9443}}},
	{id: "caddy", name: "site files, snippet and automatic HTTPS", files: map[string]string{
		"/etc/caddy/Caddyfile": "{\n  email ops@example.test\n}\n(common) {\n  encode gzip\n}\nimport sites/*\nauto.example.test {\n  import common\n  tls internal\n  respond \"Don't {x}\"\n}\n",
		"/etc/caddy/sites/a":   "https://app.example.test:8443 {\n  tls /etc/tls-example/a.crt /etc/tls-example/a.key {\n    protocols tls1.3\n  }\n  header X {env.NAME}\n}\n"},
		want: []want{at(separate, "app.example.test", 8443)}},
	{id: "caddy", name: "environment placeholder", files: map[string]string{"/etc/caddy/Caddyfile": "x.example.test {\n tls {$CERT} {$KEY}\n}\n"},
		want: []want{{layout: LayoutUnknown, state: StateUnresolved}}, notes: []string{ReasonVariable}},
	{id: "traefik", name: "file provider directory with YAML and TOML", files: map[string]string{
		"/etc/traefik/traefik.yml":    "providers:\n  file:\n    directory: /etc/traefik/dynamic\ncertificatesResolvers:\n  le:\n    acme:\n      storage: /data/acme.json\n",
		"/etc/traefik/dynamic/a.yml":  "tls:\n  certificates:\n    - certFile: /etc/tls-example/a.crt\n      keyFile: /etc/tls-example/a.key\n",
		"/etc/traefik/dynamic/b.toml": "[[tls.certificates]]\n  certFile = \"/etc/tls-example/b.crt\" # b\n  keyFile = \"/etc/tls-example/b.key\"\n"},
		want: []want{separate, {cert: c2, key: k2, layout: LayoutPEM, state: StateRead, leaf: "b"}}, notes: []string{ReasonSource}},
	{id: "lighttpd", name: "socket block, include and shell include", files: map[string]string{
		"/etc/lighttpd/lighttpd.conf":   "server.modules = (\n  \"mod_openssl\",\n)\ninclude \"conf.d/tls.conf\"\ninclude_shell \"/usr/share/lighttpd/x.pl\"\n",
		"/etc/lighttpd/conf.d/tls.conf": "$SERVER[\"socket\"] == \":443\" {\n  ssl.engine = \"enable\"\n  ssl.pemfile = \"/etc/tls-example/a.crt\"\n  ssl.privkey = \"/etc/tls-example/a.key\"\n}\n"},
		want: []want{at(separate, "", 443)}, notes: []string{ReasonCommand}},
	{id: "envoy", name: "static listener", files: map[string]string{"/etc/envoy/envoy.yaml": "static_resources:\n  listeners:\n  - filter_chains:\n    - transport_socket:\n        typed_config:\n" +
		"          common_tls_context:\n            tls_certificates:\n            - certificate_chain: {filename: /etc/tls-example/a.crt}\n              private_key: {filename: /etc/tls-example/a.key}\n"},
		want: []want{separate}},
	{id: "gitlab", name: "bundled nginx", files: map[string]string{"/var/opt/gitlab/nginx/conf/nginx.conf": "http { include /var/opt/gitlab/nginx/conf/service_conf/*.conf; }",
		"/var/opt/gitlab/nginx/conf/service_conf/gitlab-rails.conf": "server { listen *:443 ssl; server_name git.example.test; ssl_certificate /etc/tls-example/a.crt; ssl_certificate_key /etc/tls-example/a.key; }"},
		want: []want{at(separate, "git.example.test", 443)}},
	{id: "stunnel", name: "server and client services", files: map[string]string{"/etc/stunnel/a.conf": "; global\ncert = /etc/tls-example/a.crt\nkey = /etc/tls-example/a.key\n[in]\naccept = 993\n" +
		"[out]\nclient = yes\ncert = /etc/tls-example/b.crt\n"}, want: []want{separate}},
	{id: "postfix", name: "parameter references and continuation", files: map[string]string{
		"/etc/postfix/main.cf": "tls_dir = /etc/tls-example\n# comment\nsmtpd_tls_cert_file =\n  $tls_dir/a.crt\nsmtpd_tls_key_file = ${tls_dir}/a.key\nsmtp_tls_cert_file = /none.crt\n"},
		want: []want{separate}},
	{id: "postfix", name: "chain files", files: map[string]string{"/etc/postfix/main.cf": "smtpd_tls_chain_files = /etc/tls-example/a.key,\n /etc/tls-example/a.crt, /etc/tls-example/kc.pem\n",
		"/etc/tls-example/kc.pem": "@key:c+@cert:c"}, want: []want{separate, {cert: "/etc/tls-example/kc.pem", layout: LayoutCombined, state: StateRead, leaf: "c"}}},
	{id: "dovecot", name: "2.3 file prefix and include", files: map[string]string{"/etc/dovecot/dovecot.conf": "!include conf.d/*.conf\n!include_try local.conf\n",
		"/etc/dovecot/conf.d/10-ssl.conf": "ssl = required\nssl_cert = </etc/tls-example/a.crt\nssl_key = </etc/tls-example/a.key\nlocal_name b.example.test {\n  ssl_cert=</etc/tls-example/b.crt\n  ssl_key=</etc/tls-example/b.key\n}\n"},
		want: []want{separate, {cert: c2, key: k2, layout: LayoutPEM, state: StateRead, leaf: "b"}}},
	{id: "dovecot", name: "2.4 names", files: map[string]string{"/etc/dovecot/dovecot.conf": "ssl_server_cert_file = /etc/tls-example/a.crt\nssl_server_key_file = /etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "exim", name: "macro and expansion", files: map[string]string{"/etc/exim/exim.conf": "TLSDIR = /etc/tls-example\ntls_certificate = TLSDIR/a.crt\ntls_privatekey = TLSDIR/a.key\n"}, want: []want{separate}},
	{id: "exim", name: "run-time expansion", files: map[string]string{"/etc/exim/exim.conf": "tls_certificate = ${if exists{/x}{/x}{/y}}\n"},
		want: []want{{layout: LayoutUnknown, state: StateUnresolved}}, notes: []string{ReasonVariable}},
	{id: "cyrus", name: "imapd.conf", files: map[string]string{"/etc/imapd.conf": "configdirectory: /var/lib/imap\ntls_server_cert: /etc/tls-example/a.crt\ntls_server_key: /etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "proftpd", name: "virtual host", files: map[string]string{"/etc/proftpd/proftpd.conf": "Include /etc/proftpd/tls.conf\n",
		"/etc/proftpd/tls.conf": "<IfModule mod_tls.c>\nTLSRSACertificateFile /etc/tls-example/a.crt\nTLSRSACertificateKeyFile /etc/tls-example/a.key\n</IfModule>\n"}, want: []want{separate}},
	{id: "vsftpd", name: "enabled", files: map[string]string{"/etc/vsftpd.conf": "ssl_enable=YES\nrsa_cert_file=/etc/tls-example/a.crt\nrsa_private_key_file=/etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "vsftpd", name: "TLS off", files: map[string]string{"/etc/vsftpd.conf": "ssl_enable=NO\nrsa_cert_file=/etc/tls-example/a.crt\n"}},
	{id: "openldap", name: "cn=config with folded line", files: map[string]string{
		"/etc/ldap/slapd.d/cn=config.ldif": "dn: cn=config\nobjectClass: olcGlobal\nolcTLSCertificateFile: /etc/tls-exam\n ple/a.crt\nolcTLSCertificateKeyFile: /etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "openldap", name: "slapd.conf", files: map[string]string{"/etc/openldap/slapd.conf": "TLSCertificateFile /etc/tls-example/a.crt\nTLSCertificateKeyFile /etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "389ds", name: "one database for each instance", files: map[string]string{
		"/etc/dirsrv/slapd-example/dse.ldif": "dn: cn=config\nnsslapd-localhost: ldap.example.test\nnsslapd-secureport: 1636\nnsslapd-security: on\nnsslapd-rootpw: {PBKDF2}invented\n\n" +
			"dn: cn=RSA,cn=encryption,cn=config\nnsSSLPersonalitySSL: Server-Cert\nnsSSLActivation: on\n",
		"/etc/dirsrv/slapd-example/cert9.db":     "db",
		"/etc/dirsrv/slapd-two/dse.ldif":         "dn: cn=config\nnsslapd-certdir: /srv/dirsrv/very-long\n -name\nnsslapd-localhost: two\nnsslapd-security: on\n",
		"/etc/dirsrv/slapd-off/dse.ldif":         "dn: cn=config\nnsslapd-security: off\n",
		"/etc/dirsrv/slapd-old.removed/dse.ldif": "dn: cn=config\nnsslapd-security: on\n",
		"/etc/dirsrv/slapd-encoded/dse.ldif":     "dn: cn=config\nnsslapd-certdir:: L3Nydi9pbnZlbnRlZA==\nnsslapd-security: on\n",
		"/etc/dirsrv/slapd-two-words/dse.ldif":   "dn: cn=config\nnsslapd-certdir: /srv/a nsslapd-rootpw: invented\nnsslapd-security: on\n",
		"/etc/dirsrv/slapd-no-security/dse.ldif": "dn: cn=config\nnsslapd-port: 389\n",
	}, want: []want{{cert: "/etc/dirsrv/slapd-example/cert9.db", layout: LayoutNSS, state: StateUnsupported, dns: "ldap.example.test", port: 1636, unit: "dirsrv@example.service"},
		{cert: "/srv/dirsrv/very-long-name/cert9.db", layout: LayoutNSS, state: StateMissing, port: 636, unit: "dirsrv@two.service"}}, notes: []string{ReasonSyntax}},
	{id: "samba", name: "named files", files: map[string]string{"/etc/samba/smb.conf": "[global]\n  tls enabled = yes\n  tls certfile = /etc/tls-example/a.crt\n  tls keyfile = /etc/tls-example/a.key\n[share]\n path = /srv\n"}, want: []want{separate}},
	{id: "samba", name: "domain controller default", files: map[string]string{"/etc/samba/smb.conf": "[global]\nserver role = active directory domain controller\n",
		"/var/lib/samba/private/tls/cert.pem": "@cert:a", "/var/lib/samba/private/tls/key.pem": "@key:a"},
		want: []want{{cert: "/var/lib/samba/private/tls/cert.pem", key: "/var/lib/samba/private/tls/key.pem", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "freeradius", name: "variables and enabled modules", files: map[string]string{
		"/etc/raddb/radiusd.conf":     "raddbdir = /etc/raddb\nconfdir = ${raddbdir}\ncertdir = ${confdir}/certs\nmodules {\n  $INCLUDE mods-enabled/\n}\n",
		"/etc/raddb/mods-enabled/eap": "eap {\n  tls-config tls-common {\n    private_key_file = ${certdir}/a.key\n    certificate_file = ${certdir}/a.crt\n    ca_file = ${certdir}/ca.crt\n  }\n  update { reply:X = \"%{User-Name}\" }\n}\n",
		"/etc/raddb/certs/a.crt":      "@cert:a", "/etc/raddb/certs/a.key": "@key:a"},
		want: []want{{cert: "/etc/raddb/certs/a.crt", key: "/etc/raddb/certs/a.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "packetfence", name: "portal and RADIUS files", files: map[string]string{"/usr/local/pf/conf/ssl/server.pem": "@cert:a+@key:a", "/usr/local/pf/raddb/certs/server.crt": "@cert:b", "/usr/local/pf/raddb/certs/server.key": "@key:b"},
		want: []want{{cert: "/usr/local/pf/conf/ssl/server.pem", layout: LayoutCombined, state: StateRead, leaf: "a"},
			{cert: "/usr/local/pf/raddb/certs/server.crt", key: "/usr/local/pf/raddb/certs/server.key", layout: LayoutPEM, state: StateRead, leaf: "b"}}},
	{id: "openvpn", name: "relative files and inline certificate", files: map[string]string{"/etc/openvpn/server/a.conf": "port 1194\nserver 192.0.2.0 255.255.255.0\ncert a.crt # own\nkey a.key\n", "/etc/openvpn/server/b.conf": "tls-server\n<cert>\n-----BEGIN CERTIFICATE-----\n</cert>\n",
		"/etc/openvpn/server/a.crt": "@cert:a", "/etc/openvpn/server/a.key": "@key:a"},
		want: []want{{cert: "/etc/openvpn/server/a.crt", key: "/etc/openvpn/server/a.key", layout: LayoutPEM, state: StateRead, leaf: "a", unit: "openvpn-server@a.service"}}, notes: []string{ReasonSource}},
	{id: "openvpn", name: "two instances with the same files and a client", files: map[string]string{
		"/etc/openvpn/server/tcp.conf": "proto tcp-server\nmode server\ntls-server\ncert /etc/tls-example/a.crt\nkey /etc/tls-example/a.key\naskpass /etc/openvpn/invented\n",
		"/etc/openvpn/server/udp.conf": "server-bridge\ncert /etc/tls-example/a.crt\nkey /etc/tls-example/a.key\nextra-certs /etc/tls-example/b.crt\n",
		"/etc/openvpn/old.conf":        "server 198.51.100.0 255.255.255.0\npkcs12 old.p12\n", "/etc/openvpn/old.p12": "\x30\x82\x01\x00store",
		"/etc/openvpn/branch.conf": "client\nremote vpn.example.test\ncert /etc/tls-example/b.crt\nkey /etc/tls-example/b.key\n"},
		want: []want{{cert: c1, key: k1, layout: LayoutPEM, state: StateRead, leaf: "a", unit: "openvpn-server@tcp.service"},
			{cert: c1, key: k1, chain: c2, layout: LayoutPEM, state: StateRead, leaf: "a", unit: "openvpn-server@udp.service"},
			{cert: "/etc/openvpn/old.p12", layout: LayoutPKCS12, state: StatePassword, unit: "openvpn@old.service"}}},
	{id: "openvpn", name: "options with dashes", files: map[string]string{
		"/etc/openvpn/server/a.conf": "--server 192.0.2.0 255.255.255.0\n--cert /etc/tls-example/a.crt\n--key /etc/tls-example/a.key\n--extra-certs /etc/tls-example/b.crt\n",
		"/etc/openvpn/server/b.conf": "--mode server\ntls-server\n--pkcs12 old.p12\n--config more.conf\n", "/etc/openvpn/server/old.p12": "\x30\x82\x01\x00store",
		"/etc/openvpn/branch.conf": "--client\n--cert /etc/tls-example/b.crt\n--key /etc/tls-example/b.key\n"},
		want: []want{{cert: c1, key: k1, chain: c2, layout: LayoutPEM, state: StateRead, leaf: "a", unit: "openvpn-server@a.service"},
			{cert: "/etc/openvpn/server/old.p12", layout: LayoutPKCS12, state: StatePassword, unit: "openvpn-server@b.service"}}, notes: []string{ReasonOtherFormat}},
	{id: "strongswan", name: "local certificate by name", files: map[string]string{"/etc/swanctl/swanctl.conf": "include conf.d/*.conf\n",
		"/etc/swanctl/conf.d/a.conf": "connections {\n  site {\n    local {\n      certs = a.crt\n    }\n    remote {\n      certs = peer.crt\n    }\n  }\n}\n", "/etc/swanctl/x509/a.crt": "@cert:a"},
		want: []want{{cert: "/etc/swanctl/x509/a.crt", layout: LayoutPEM, state: StateRead, leaf: "a"}}, notes: []string{ReasonKeyUnmatched}},
	{id: "strongswan", name: "the only key next to shared secrets", files: map[string]string{
		"/etc/swanctl/swanctl.conf": "connections {\n  a { local { certs = a.crt } }\n}\nsecrets { ike { secret = invented } }\n",
		"/etc/swanctl/x509/a.crt":   "@cert:a", "/etc/swanctl/private/a.key": "@key:a"},
		want: []want{{cert: "/etc/swanctl/x509/a.crt", key: "/etc/swanctl/private/a.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "coturn", name: "configuration file", files: map[string]string{"/etc/turnserver.conf": "tls-listening-port=5349\ncert=/etc/tls-example/a.crt\npkey=/etc/tls-example/a.key\n"}, want: []want{at(separate, "", 5349)}},
	{id: "asterisk", name: "PJSIP transport and HTTP", files: map[string]string{"/etc/asterisk/pjsip.conf": "#include pjsip_tls.conf\n", "/etc/asterisk/pjsip_tls.conf": "[transport-tls]\ntype=transport\ncert_file=/etc/tls-example/a.crt ; own\npriv_key_file=/etc/tls-example/a.key\n",
		"/etc/asterisk/http.conf": "[general]\ntlscertfile = /etc/tls-example/b.crt\ntlsprivatekey => /etc/tls-example/b.key\n"}, want: []want{separate, {cert: c2, key: k2, layout: LayoutPEM, state: StateRead, leaf: "b"}}},
	{id: "cups", name: "server keychain directory", files: map[string]string{"/etc/cups/ssl/print.example.test.crt": "@cert:a", "/etc/cups/ssl/print.example.test.key": "@key:a"},
		want: []want{{cert: "/etc/cups/ssl/print.example.test.crt", key: "/etc/cups/ssl/print.example.test.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "postgresql", name: "include directory overrides", files: map[string]string{"/etc/postgresql/17/main/postgresql.conf": "ssl = on\nssl_cert_file = '/none.crt'  # old\nssl_key_file = '/none.key'\ninclude_dir = 'conf.d'\n",
		"/etc/postgresql/17/main/conf.d/tls.conf": "ssl_cert_file '/etc/tls-example/a.crt'\nssl_key_file = '/etc/tls-example/a.key'\n"}, want: []want{separate}},
	{id: "postgresql", name: "default names in the data directory", files: map[string]string{"/var/lib/pgsql/data/postgresql.conf": "ssl = on\n", "/var/lib/pgsql/data/server.crt": "@cert:a", "/var/lib/pgsql/data/server.key": "@key:a"},
		want: []want{{cert: "/var/lib/pgsql/data/server.crt", key: "/var/lib/pgsql/data/server.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "mysql", name: "includedir and client section", files: map[string]string{"/etc/mysql/my.cnf": "[client]\nssl-cert=/none.crt\n!includedir /etc/mysql/conf.d/\n", "/etc/mysql/conf.d/tls.cnf": "[mysqld]\nssl_cert = /etc/tls-example/a.crt\nssl-key = /etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "mongodb", name: "combined file", files: map[string]string{"/etc/mongod.conf": "net:\n  tls:\n    mode: requireTLS\n    certificateKeyFile: /etc/tls-example/a.pem\n"}, want: []want{{cert: p1, layout: LayoutCombined, state: StateRead, leaf: "a"}}},
	{id: "redis", name: "redis.conf", files: map[string]string{"/etc/redis/redis.conf": "tls-port 6380\ntls-cert-file /etc/tls-example/a.crt\ntls-key-file /etc/tls-example/a.key\n"}, want: []want{at(separate, "", 6380)}},
	{id: "rabbitmq", name: "with advanced.config", files: map[string]string{"/etc/rabbitmq/rabbitmq.conf": "listeners.ssl.default = 5671\nssl_options.certfile = /etc/tls-example/a.crt\nssl_options.keyfile = /etc/tls-example/a.key\n", "/etc/rabbitmq/advanced.config": "[]."},
		want: []want{at(separate, "", 5671)}, notes: []string{ReasonOtherFormat}},
	{id: "mosquitto", name: "two listeners", files: map[string]string{"/etc/mosquitto/mosquitto.conf": "include_dir /etc/mosquitto/conf.d\n",
		"/etc/mosquitto/conf.d/tls.conf": "listener 8883\ncertfile /etc/tls-example/a.crt\nkeyfile /etc/tls-example/a.key\nlistener 8884\ncertfile /etc/tls-example/b.crt\nkeyfile /etc/tls-example/b.key\n"},
		want: []want{separate, {cert: c2, key: k2, layout: LayoutPEM, state: StateRead, leaf: "b"}}},
	{id: "elasticsearch", name: "flat PEM and nested PKCS#12", files: map[string]string{"/etc/elasticsearch/elasticsearch.yml": "xpack.security.http.ssl.certificate: certs/a.crt\nxpack.security.http.ssl.key: certs/a.key\nxpack:\n  security.transport.ssl:\n    keystore.path: certs/t.p12\n",
		"/etc/elasticsearch/certs/a.crt": "@cert:a", "/etc/elasticsearch/certs/a.key": "@key:a", "/etc/elasticsearch/certs/t.p12": "\x30\x82\x01\x00store"},
		want: []want{{cert: "/etc/elasticsearch/certs/a.crt", key: "/etc/elasticsearch/certs/a.key", layout: LayoutPEM, state: StateRead, leaf: "a"},
			{cert: "/etc/elasticsearch/certs/t.p12", layout: LayoutPKCS12, state: StatePassword}}},
	{id: "opensearch", name: "HTTP layer", files: map[string]string{"/etc/opensearch/opensearch.yml": "plugins.security.ssl.http.pemcert_filepath: /etc/tls-example/a.crt\nplugins.security.ssl.http.pemkey_filepath: /etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "kibana", name: "kibana.yml", files: map[string]string{"/etc/kibana/kibana.yml": "server.ssl.enabled: true\nserver.ssl.certificate: /etc/tls-example/a.crt\nserver.ssl.key: /etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "grafana", name: "server section", files: map[string]string{"/etc/grafana/grafana.ini": "[server]\nprotocol = https\n;cert_file = /old\ndomain = graphs.example.test\ncert_file = /etc/tls-example/a.crt\ncert_key = /etc/tls-example/a.key\n[database]\n"}, want: []want{at(separate, "graphs.example.test", 0)}},
	{id: "prometheus", name: "web configuration", files: map[string]string{"/etc/prometheus/web.yml": "tls_server_config:\n  cert_file: a.crt\n  key_file: a.key\n", "/etc/prometheus/a.crt": "@cert:a", "/etc/prometheus/a.key": "@key:a"},
		want: []want{{cert: "/etc/prometheus/a.crt", key: "/etc/prometheus/a.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "zabbix-server", name: "zabbix_server.conf", files: map[string]string{"/etc/zabbix/zabbix_server.conf": "ListenPort=10061\nTLSCertFile=/etc/tls-example/a.crt\nTLSKeyFile=/etc/tls-example/a.key\n"}, want: []want{at(separate, "", 10061)}},
	{id: "zabbix-proxy", name: "zabbix_proxy.conf", files: map[string]string{"/etc/zabbix/zabbix_proxy.conf": "TLSCertFile=/etc/tls-example/a.crt\nTLSKeyFile=/etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "zabbix-agent", name: "zabbix_agentd.conf", files: map[string]string{"/etc/zabbix/zabbix_agentd.conf": "TLSCertFile=/etc/tls-example/a.crt\nTLSKeyFile=/etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "zabbix-agent2", name: "included file", files: map[string]string{"/etc/zabbix/zabbix_agent2.conf": "Include=/etc/zabbix/zabbix_agent2.d/*.conf\n", "/etc/zabbix/zabbix_agent2.d/tls.conf": "TLSCertFile=/etc/tls-example/a.crt\nTLSKeyFile=/etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "nrpe", name: "nrpe.cfg", files: map[string]string{"/etc/nagios/nrpe.cfg": "ssl_cert_file=/etc/tls-example/a.crt\nssl_privatekey_file=/etc/tls-example/a.key\n"}, want: []want{separate}},
	{id: "icinga2", name: "own CA", files: map[string]string{"/var/lib/icinga2/certs/mon.example.test.crt": "@cert:a", "/var/lib/icinga2/certs/mon.example.test.key": "@key:a"},
		want: []want{{cert: "/var/lib/icinga2/certs/mon.example.test.crt", key: "/var/lib/icinga2/certs/mon.example.test.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "graylog", name: "HTTPS on", files: map[string]string{"/etc/graylog/server/server.conf": "http_enable_tls = true\nhttp_bind_address = 192.0.2.4:9000\nhttp_tls_cert_file = /etc/tls-example/a.crt\nhttp_tls_key_file = /etc/tls-example/a.key\n"}, want: []want{at(separate, "", 9000)}},
	{id: "gitea", name: "app.ini", files: map[string]string{"/etc/gitea/app.ini": "[server]\nPROTOCOL = https\nHTTP_PORT = 3000\nCERT_FILE = /etc/tls-example/a.crt\nKEY_FILE = custom/a.key\n"},
		want: []want{{cert: c1, layout: LayoutPEM, state: StateRead, leaf: "a", port: 3000}}, notes: []string{ReasonRelative, ReasonKeyUnmatched}},
	{id: "jenkins", name: "systemd drop-in with a password next to it", files: map[string]string{"/etc/systemd/system/jenkins.service.d/override.conf": "[Service]\nEnvironment=\"JENKINS_HTTPS_KEYSTORE=/var/lib/jenkins/a.jks\"\nEnvironment=\"JENKINS_HTTPS_KEYSTORE_PASSWORD=invented\"\n", "/var/lib/jenkins/a.jks": "@jks:a"},
		want: []want{{cert: "/var/lib/jenkins/a.jks", layout: LayoutJKS, state: StateRead, leaf: "a"}}},
	{id: "jenkins", name: "command line", files: map[string]string{"/proc/7/cmdline": "java\x00-jar\x00jenkins.war\x00--httpsKeyStorePassword=invented\x00--httpsCertificate=/etc/tls-example/a.crt\x00--httpsPrivateKey=/etc/tls-example/a.key\x00"},
		units: []Unit{{Name: "jenkins.service", Running: true, PID: 7}}, want: []want{separate}},
	{id: "tomcat", name: "PEM and keystore connectors", files: map[string]string{"/etc/tomcat10/server.xml": "<?xml version=\"1.0\"?><Server><Service><Connector port=\"8443\"><SSLHostConfig><Certificate certificateFile=\"/etc/tls-example/a.crt\" certificateKeyFile=\"/etc/tls-example/a.key\"/></SSLHostConfig></Connector>" +
		"<Connector port=\"9443\"><SSLHostConfig><Certificate certificateKeystoreFile=\"/etc/tls-example/b.jks\" certificateKeystorePassword=\"invented\"/></SSLHostConfig></Connector>" +
		"<Connector port=\"9444\" keystoreFile=\"${catalina.base}/conf/x.p12\"/></Service></Server>", "/etc/tls-example/b.jks": "@jks:b"},
		want: []want{at(separate, "", 8443), {cert: "/etc/tls-example/b.jks", layout: LayoutJKS, state: StateRead, leaf: "b", port: 9443}, {layout: LayoutUnknown, state: StateUnresolved, port: 9444}}, notes: []string{ReasonVariable}},
	{id: "jetty", name: "ssl module", files: map[string]string{"/etc/jetty9/start.d/ssl.ini": "--module=ssl\njetty.ssl.port=8443\njetty.sslContext.keyStorePath=/etc/tls-example/a.p12\n", "/etc/tls-example/a.p12": "\x30\x82\x01\x00store"},
		want: []want{{cert: "/etc/tls-example/a.p12", layout: LayoutPKCS12, state: StatePassword, port: 8443}}},
	{id: "wildfly", name: "Elytron key store", files: map[string]string{"/opt/wildfly/standalone/configuration/standalone.xml": "<server><tls><key-stores><key-store name=\"a\"><credential-reference clear-text=\"invented\"/><file path=\"a.jks\" relative-to=\"jboss.server.config.dir\"/></key-store></key-stores></tls><file path=\"/var/log/x.pem\"/></server>",
		"/opt/wildfly/standalone/configuration/a.jks": "@jks:a"}, want: []want{{cert: "/opt/wildfly/standalone/configuration/a.jks", layout: LayoutJKS, state: StateRead, leaf: "a"}}},
	{id: "keycloak", name: "keycloak.conf", files: map[string]string{"/opt/keycloak/conf/keycloak.conf": "hostname=id.example.test\nhttps-certificate-file=/etc/tls-example/a.crt\nhttps-certificate-key-file=/etc/tls-example/a.key\n"}, want: []want{at(separate, "id.example.test", 0)}},
	{id: "vault", name: "two listeners, one without TLS", files: map[string]string{"/etc/vault.d/vault.hcl": "/* main */\nlistener \"tcp\" {\n  address = \"192.0.2.9:8200\" // api\n  tls_cert_file = \"/etc/tls-example/a.crt\"\n  tls_key_file = \"/etc/tls-example/a.key\"\n}\nlistener \"tcp\" {\n  tls_disable = true\n  tls_cert_file = \"/etc/tls-example/b.crt\"\n}\n"},
		want: []want{at(separate, "", 8200)}},
	{id: "minio", name: "directory from the command line", files: map[string]string{"/proc/9/cmdline": "/usr/local/bin/minio\x00server\x00--certs-dir\x00/etc/minio/certs\x00/data\x00", "/etc/minio/certs/public.crt": "@cert:a", "/etc/minio/certs/private.key": "@key:a"},
		units: []Unit{{Name: "minio.service", Running: true, PID: 9}}, want: []want{{cert: "/etc/minio/certs/public.crt", key: "/etc/minio/certs/private.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "registry", name: "config.yml", files: map[string]string{"/etc/docker/registry/config.yml": "version: 0.1\nhttp:\n  addr: :5000\n  tls:\n    certificate: /etc/tls-example/a.crt\n    key: /etc/tls-example/a.key\n"}, want: []want{at(separate, "", 5000)}},
	{id: "docker", name: "daemon.json", files: map[string]string{"/etc/docker/daemon.json": "{\"tlsverify\": true, \"tlscert\": \"/etc/tls-example/a.crt\", \"tlskey\": \"/etc/tls-example/a.key\"}"}, want: []want{separate}},
	{id: "harbor", name: "harbor.yml", files: map[string]string{"/opt/harbor/harbor.yml": "hostname: hub.example.test\nhttps:\n  port: 443\n  certificate: /etc/tls-example/a.crt\n  private_key: /etc/tls-example/a.key\n"}, want: []want{at(separate, "hub.example.test", 443)}},
	{id: "cockpit", name: "last file wins", files: map[string]string{"/etc/cockpit/ws-certs.d/0-self-signed.cert": "@cert:b+@key:b", "/etc/cockpit/ws-certs.d/50-site.cert": "@cert:a", "/etc/cockpit/ws-certs.d/50-site.key": "@key:a"},
		want: []want{{cert: "/etc/cockpit/ws-certs.d/50-site.cert", key: "/etc/cockpit/ws-certs.d/50-site.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "webmin", name: "combined file", files: map[string]string{"/etc/webmin/miniserv.conf": "ssl=1\nport=10000\nkeyfile=/etc/tls-example/a.pem\n"},
		want: []want{{cert: p1, layout: LayoutCombined, state: StateRead, leaf: "a", port: 10000}}},
	{id: "usermin", name: "separate files", files: map[string]string{"/etc/usermin/miniserv.conf": "ssl=1\nkeyfile=/etc/tls-example/b.key\ncertfile=/etc/tls-example/b.crt\n"},
		want: []want{{cert: c2, key: k2, layout: LayoutPEM, state: StateRead, leaf: "b"}}},
	{id: "unifi", name: "keystore", files: map[string]string{"/var/lib/unifi/keystore": "@jks:a"}, want: []want{{cert: "/var/lib/unifi/keystore", layout: LayoutJKS, state: StateRead, leaf: "a"}}},
	{id: "proxmox", name: "node certificate", files: map[string]string{"/etc/pve/local/pve-ssl.pem": "@cert:a", "/etc/pve/local/pve-ssl.key": "@key:a"},
		want: []want{{cert: "/etc/pve/local/pve-ssl.pem", key: "/etc/pve/local/pve-ssl.key", layout: LayoutPEM, state: StateRead, leaf: "a"}}},
	{id: "containers", name: "Docker bind mounts and a Quadlet", files: map[string]string{
		"/var/lib/docker/containers/ab12/config.v2.json": `{"Name":"/web","Config":{"Env":["PASSWORD=invented"]},"MountPoints":{"/certs":{"Type":"bind","Source":"/srv/web/certs"},"/v":{"Type":"volume","Source":"/var/lib/docker/volumes/x"}}}`,
		"/srv/web/certs/site.crt":                        "@cert:a", "/srv/web/certs/site.key": "@key:a", "/srv/web/certs/ca.crt": "@cert:ca", "/etc/containers/systemd/proxy.container": "[Container]\nImage=example.test/proxy\nVolume=/srv/proxy/b.pem:/tls/b.pem:ro\n", "/srv/proxy/b.pem": "@cert:b+@key:b"},
		want: []want{{cert: "/srv/web/certs/site.crt", key: "/srv/web/certs/site.key", layout: LayoutPEM, state: StateRead, leaf: "a"}, {cert: "/srv/proxy/b.pem", layout: LayoutCombined, state: StateRead, leaf: "b"}}},
}

func TestCatalogueFixtures(t *testing.T) {
	t.Parallel()
	covered := map[string]bool{}
	for _, f := range fixtures {
		covered[f.id] = true
		t.Run(f.id+"/"+f.name, func(t *testing.T) {
			t.Parallel()
			m := &maker{t: t, made: map[string]issued{}}
			root := hostRoot(t, m, pair(f.files))
			got, ok := inspect(t.Context(), &Reader{Root: root}, Lookup(f.id), f.units)
			if !ok {
				t.Fatal("service not found")
			}
			if len(got.Uses) != len(f.want) {
				t.Fatalf("%d uses, want %d: %+v, reasons %v", len(got.Uses), len(f.want), got.Uses, got.Reasons)
			}
			for i, w := range f.want {
				u := got.Uses[i]
				if u.Cert != w.cert || u.Key != w.key || u.Chain != w.chain || u.Layout != w.layout || u.State != w.state || u.Port != w.port || u.Unit != w.unit {
					t.Errorf("use %d: got %+v, want %+v", i, u, w)
				}
				if w.dns != "" && !slices.Contains(u.Names, w.dns) {
					t.Errorf("use %d: names %v lack %s", i, u.Names, w.dns)
				}
				if w.leaf != "" && (u.Leaf == nil || !bytes.Equal(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: u.Leaf.Raw}), m.get(w.leaf).cert)) {
					t.Errorf("use %d: wrong certificate", i)
				}
				if (w.key != "") != (u.KeyFile != nil) {
					t.Errorf("use %d: key metadata %v", i, u.KeyFile)
				}
			}
			slices.Sort(got.Reasons)
			notes := slices.Clone(f.notes)
			slices.Sort(notes)
			if !slices.Equal(got.Reasons, notes) {
				t.Errorf("reasons %v, want %v", got.Reasons, notes)
			}
			for _, r := range got.Reasons {
				if !slices.Contains(Reasons(), r) {
					t.Errorf("unlisted reason %q", r)
				}
			}
			if text := fmt.Sprintf("%+v", got.Uses); strings.Contains(text, "invented") || strings.Contains(text, "PRIVATE") {
				t.Error("a secret from the configuration reached the result")
			}
		})
	}
	for _, s := range Catalogue() {
		if !covered[s.ID] {
			t.Errorf("%s has no fixture", s.ID)
		}
	}
}

func TestCatalogueRows(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, s := range Catalogue() {
		if seen[s.ID] || s.Label == "" || !strings.HasPrefix(s.Docs, "http") {
			t.Errorf("%s: duplicate or incomplete row", s.ID)
		}
		seen[s.ID] = true
		if (s.Delivery == nil) == (s.Blocker == "") {
			t.Errorf("%s: needs either a delivery or a reason why there is none", s.ID)
		}
		if d := s.Delivery; d != nil {
			if d.Action != "reload" && d.Action != "restart" || len(s.Units) == 0 {
				t.Errorf("%s: action %q", s.ID, d.Action)
			}
			if len(d.Activate) > 0 && (d.Kind != "generic_unit" || d.Action != "reload" || len(d.Tests) != 1 || d.Loads == "") {
				t.Errorf("%s: its own activation needs one test and a name: %+v", s.ID, d)
			}
			commands := slices.Clone(d.Tests)
			if len(d.Activate) > 0 {
				commands = append(commands, d.Activate)
			}
			for _, test := range commands {
				if len(test) < 2 || !strings.HasPrefix(test[0], "/usr/") && !strings.HasPrefix(test[0], "/opt/gitlab/") || strings.ContainsAny(strings.Join(test, " "), "$%*;|&<>`") {
					t.Errorf("%s: unsafe fixed command %q", s.ID, test)
				}
			}
		}
	}
}

func TestInspectionBounds(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	service := Lookup("nginx")
	run := func(ctx context.Context, files map[string]string) Found {
		found, _ := inspect(ctx, &Reader{Root: hostRoot(t, m, pair(files))}, service, nil)
		return found
	}
	loop := run(t.Context(), map[string]string{"/etc/nginx/nginx.conf": "include nginx.conf; include a.conf; server { ssl_certificate /etc/tls-example/a.crt; ssl_certificate_key /etc/tls-example/a.key; }",
		"/etc/nginx/a.conf": "include nginx.conf;"})
	if len(loop.Uses) != 1 {
		t.Fatalf("include loop: %+v", loop)
	}
	big := run(t.Context(), map[string]string{"/etc/nginx/nginx.conf": strings.Repeat("#", maxConfigBytes+1)})
	if !slices.Equal(big.Reasons, []string{ReasonLimit}) {
		t.Fatalf("oversized file: %v", big.Reasons)
	}
	many := strings.Builder{}
	for i := range maxUses + 5 {
		fmt.Fprintf(&many, "server { ssl_certificate /missing/%d.crt; ssl_certificate_key /missing/%d.key; }\n", i, i)
	}
	limited := run(t.Context(), map[string]string{"/etc/nginx/nginx.conf": many.String()})
	if len(limited.Uses) != maxUses || !slices.Contains(limited.Reasons, ReasonLimit) || limited.Uses[0].State != StateMissing {
		t.Fatalf("too many uses: %d, %v", len(limited.Uses), limited.Reasons)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if found, complete := Discover(ctx, &Reader{Root: t.TempDir()}, nil); complete || len(found) != 0 {
		t.Fatal("a cancelled inspection claimed to be complete")
	}
	if found, complete := Discover(t.Context(), &Reader{Root: t.TempDir()}, []Unit{{Name: "nginx.service", Running: true}, {Name: "unrelated.service", Running: true}}); !complete ||
		len(found) != 1 || !slices.Equal(found[0].Reasons, []string{ReasonNoConfig}) {
		t.Fatalf("running service without a configuration: %+v", found)
	}
}

func TestKeyContentsStayInTheFile(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	root := hostRoot(t, m, map[string]string{"/a.pem": "@key:a+@cert:a", "/a.jks": "@jks:a", "/a.der": "@der:a", "/ca.pem": "@cert:ca+@cert:a", "/none.pem": "@key:a",
		"/bad.pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "/cut.jks": "\xfe\xed\xfe\xed\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00\x01\x00\x01a", "/empty.pem": ""})
	for name, want := range map[string]struct {
		state, layout string
		leaf, key     bool
	}{
		"/a.pem": {StateRead, LayoutCombined, true, true}, "/a.jks": {StateRead, LayoutJKS, true, true}, "/a.der": {StateRead, LayoutPEM, true, false},
		"/ca.pem": {StateIssuer, LayoutPEM, true, false}, "/none.pem": {StateEmpty, LayoutCombined, false, true}, "/bad.pem": {StateUnsupported, LayoutPEM, false, false},
		"/cut.jks": {StateUnsupported, LayoutJKS, false, false}, "/empty.pem": {StateEmpty, LayoutPEM, false, false}, "/gone.pem": {StateMissing, LayoutUnknown, false, false},
	} {
		got, _ := (&Reader{Root: root}).readMaterial(name)
		if got.state != want.state || got.layout != want.layout || (got.leaf != nil) != want.leaf || got.hasKey != want.key {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got, _ := (&Reader{Root: root}).readMaterial("/a.pem"); !got.keyFirst {
		t.Error("key order not seen")
	}
	// The file buffer is cleared, so the certificate needs its own copy.
	if got, _ := (&Reader{Root: root}).readMaterial("/a.der"); !bytes.Equal(got.leaf.Raw, m.content("@der:a")) {
		t.Error("the DER certificate changed after it was read")
	}
}

// A certificate, key or chain setting can hold a PIN or the key itself. No
// part of such a value may reach the result, in any service that has a reader
// of its own and in every position.
func TestOnlyFilePathsReachTheResult(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	sources := []string{"pkcs11:token=site;object=web?pin-value=invented", "PKCS11:object=Invented", "engine:pkcs11:invented", "Data:application/x-pem-file;base64,invented",
		"store:pkcs11:invented", "hsm+v2.x:invented", "file:invented", "-----BEGIN PRIVATE KEY-----invented", "MIIBinvented+a==", "[inline]",
		"pkcs11:object=tls?pin-value=invented", "pkcs11:object=my tls?pin-value=my invented", "pkcs11:pin-value=my invented", "/a.crt:pkcs11:object=tls?pin-value=invented"}
	// CERT, KEY and CHAIN are the positions of a value.
	configs := []struct{ id, file, text string }{
		{"nginx", "/etc/nginx/nginx.conf", "server { ssl_certificate \"CERT\"; ssl_certificate_key \"KEY\"; }"},
		{"apache", "/etc/apache2/apache2.conf", "SSLCertificateFile \"CERT\"\nSSLCertificateKeyFile \"KEY\"\nSSLCertificateChainFile \"CHAIN\"\n"},
		{"haproxy", "/etc/haproxy/haproxy.cfg", "global\n  crt-base /etc/tls-example\n  key-base /etc/tls-example\ncrt-store web\n  load crt \"CERT\" key \"KEY\"\nfrontend a\n  bind :443 ssl crt \"CERT\"\n"},
		{"caddy", "/etc/caddy/Caddyfile", "a.example.test {\n tls \"CERT\" \"KEY\"\n}\n"},
		{"caddy", "/etc/caddy/Caddyfile", "a.example.test {\n tls \"CERT\"\n}\n"},
		{"traefik", "/etc/traefik/traefik.yml", "tls:\n  certificates:\n    - certFile: \"CERT\"\n      keyFile: \"KEY\"\n"},
		{"postfix", "/etc/postfix/main.cf", "smtpd_tls_cert_file = CERT\nsmtpd_tls_key_file = KEY\nsmtpd_tls_chain_files = /etc/tls-example/a.pem, CERT part, invented\n"},
		{"dovecot", "/etc/dovecot/dovecot.conf", "ssl_cert = \"<CERT\"\nssl_key = \"<KEY\"\n"},
		{"exim", "/etc/exim/exim.conf", "tls_certificate = CERT\ntls_privatekey = KEY\n"},
		{"openvpn", "/etc/openvpn/server/a.conf", "server 192.0.2.0 255.255.255.0\ncert \"CERT\"\nkey \"KEY\"\nextra-certs \"CHAIN\"\n"},
		{"strongswan", "/etc/swanctl/swanctl.conf", "connections {\n a {\n  local {\n   certs = \"CERT\", \"b.crt\"\n  }\n }\n}\n"},
		{"strongswan", "/etc/swanctl/swanctl.conf", "connections {\n a {\n  local {\n   certs = b.crt, \"CERT\" part, invented\n  }\n }\n}\n"},
		{"freeradius", "/etc/freeradius/radiusd.conf", "tls {\n certificate_file = \"CERT\"\n private_key_file = \"KEY\"\n}\n"},
		{"lighttpd", "/etc/lighttpd/lighttpd.conf", "ssl.engine = \"enable\"\nssl.pemfile = \"CERT\"\nssl.privkey = \"KEY\"\n"},
		{"vault", "/etc/vault.d/a.hcl", "listener \"tcp\" {\n tls_cert_file = \"CERT\"\n tls_key_file = \"KEY\"\n}\n"},
		{"jenkins", "/etc/default/jenkins", "JENKINS_HTTPS_KEYSTORE=\"CERT\"\n"},
		{"tomcat", "/etc/tomcat10/server.xml", "<Server><Connector certificateFile=\"CERT\" certificateKeyFile=\"KEY\" certificateChainFile=\"CHAIN\"/></Server>"},
		{"wildfly", "/etc/wildfly/standalone.xml", "<server><key-store name=\"a\"><file path=\"CERT\"/></key-store></server>"},
		{"webmin", "/etc/webmin/miniserv.conf", "ssl=1\nkeyfile=KEY\ncertfile=CERT\n"},
		{"mongodb", "/etc/mongod.conf", "net:\n  tls:\n    certificateKeyFile: \"CERT\"\n"},
	}
	// Most formats also take the value without quotes. Then it can contain the
	// characters that separate values.
	for _, c := range configs {
		if bare := strings.NewReplacer(`"CERT"`, "CERT", `"KEY"`, "KEY", `"CHAIN"`, "CHAIN", `"<CERT"`, "<CERT", `"<KEY"`, "<KEY").Replace(c.text); bare != c.text && c.id != "tomcat" && c.id != "wildfly" {
			c.text = bare
			configs = append(configs, c)
		}
	}
	for _, c := range configs {
		root := hostRoot(t, m, pair(map[string]string{c.file: ""}))
		for _, position := range []string{"CERT", "KEY", "CHAIN"} {
			if !strings.Contains(c.text, position) {
				continue
			}
			for _, source := range sources {
				text := strings.ReplaceAll(c.text, position, source)
				text = strings.NewReplacer("CERT", c1, "KEY", k1, "CHAIN", c2).Replace(text)
				if err := os.WriteFile(filepath.Join(root, c.file), []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
				found, _ := inspect(t.Context(), &Reader{Root: root}, Lookup(c.id), nil)
				result := strings.ToLower(fmt.Sprintf("%+v", found.Uses))
				for _, part := range []string{"invented", "pkcs11", "begin", "inline", "hsm", "miib"} {
					if strings.Contains(result, part) {
						t.Errorf("%s: %q as %s reached the result: %s", c.id, source, position, result)
					}
				}
				if source == "[inline]" && strings.Contains(c.text, ": KEY") {
					continue // a list in YAML
				}
				if position == "KEY" && len(found.Uses) > 0 && !slices.ContainsFunc(found.Uses, func(u Use) bool { return (u.Cert == c1 || u.Cert == "") && u.KeyUnknown }) {
					t.Errorf("%s: %q was not marked as an unknown key", c.id, source)
				}
			}
		}
	}
}

// strongSwan finds the key by its content. A wrong file would receive the key
// of another connection, so only a single candidate is named. The secrets of
// the same file stay there, also on the line of a certificate.
func TestStrongSwanNamesOnlyTheSingleKey(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	const dir = "/etc/swanctl/"
	local := "connections {\n a {\n  local {\n   certs = a.crt\n  }\n }\n}\n"
	for name, c := range map[string]struct {
		text  string
		files map[string]string
		key   string
	}{
		"one key":                {local, nil, "private/a.key"},
		"key by type":            {local, map[string]string{"private/a.key": "", "ecdsa/a.key": "@key:a"}, "ecdsa/a.key"},
		"section with a path":    {"connections { a { local { cert-1 { file = /etc/swanctl/x509/a.crt } } } }\n", nil, "private/a.key"},
		"shared secrets":         {local + "secrets { ike-1 { secret = invented } eap-b { id = b\n secret = \"invented\" } }\n", nil, "private/a.key"},
		"two connections":        {local + "connections { b { local { certs = a.crt } } }\n", nil, "private/a.key"},
		"two keys":               {local, map[string]string{"rsa/b.key": "@key:b"}, ""},
		"no key":                 {local, map[string]string{"private/a.key": ""}, ""},
		"two certificates":       {local + "connections { b { local { certs = b.crt } } }\n", nil, ""},
		"PKCS#12 as well":        {local, map[string]string{"pkcs12/a.p12": "store"}, ""},
		"only PKCS#12":           {local, map[string]string{"private/a.key": "", "pkcs12/a.p12": "store"}, ""},
		"password of the key":    {local + "secrets { private-a { file = a.key secret = invented } }\n", nil, ""},
		"password on lines":      {local + "secrets {\n rsa {\n  file = a.key\n  secret = invented\n }\n}\n", nil, ""},
		"key on a token":         {local + "secrets { token-1 { handle = 01 pin = invented } }\n", nil, ""},
		"certificate on a token": {local + "connections { b { local { cert { handle = 02 module = invented } } } }\n", nil, ""},
		"missing include":        {local + "include /etc/swanctl/secret.conf\nsecrets { include /none/*.conf }\n", nil, "private/a.key"},
		"secret after the list":  {"connections { a { local { certs = a.crt, pkcs11:invented } } }\n", nil, ""},
		"secret as an attribute": {"connections { a { local { certs = a.crt pin = invented } } }\n", nil, "*"},
	} {
		files := map[string]string{dir + "swanctl.conf": c.text, dir + "x509/a.crt": "@cert:a", dir + "x509/b.crt": "@cert:b", dir + "private/a.key": "@key:a"}
		for file, content := range c.files {
			if files[dir+file] = content; content == "" {
				delete(files, dir+file)
			}
		}
		found, _ := inspect(t.Context(), &Reader{Root: hostRoot(t, m, files)}, Lookup("strongswan"), nil)
		result := fmt.Sprintf("%+v %v", found.Uses, found.Reasons)
		if strings.Contains(result, "invented") {
			t.Errorf("%s: a secret reached the result: %s", name, result)
		}
		if len(found.Uses) == 0 {
			t.Errorf("%s: no certificate, reasons %v", name, found.Reasons)
		}
		for _, u := range found.Uses {
			want := c.key
			if want != "" {
				want = dir + want
			}
			if c.key != "*" && u.Key != want {
				t.Errorf("%s: key %q, want %q, reasons %v", name, u.Key, want, found.Reasons)
			}
		}
	}
}

// The shared secrets of the clients and the password of the key are in the same
// files as the paths, sometimes on the same line.
func TestFreeRADIUSSecretsStayOnTheHost(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	const eap = "/etc/freeradius/3.0/mods-enabled/eap"
	for name, c := range map[string]struct {
		text string
		read bool
	}{
		"lines":                {"eap {\n tls-config tls-common {\n  private_key_password = invented\n  private_key_file = ${certdir}/a.key\n  certificate_file = ${certdir}/a.crt\n }\n}\n", true},
		"password after":       {"eap {\n tls-config a {\n  certificate_file = ${certdir}/a.crt private_key_password = invented\n  private_key_file = ${certdir}/a.key\n }\n}\n", false},
		"password after comma": {"eap {\n tls-config a {\n  certificate_file = ${certdir}/a.crt, private_key_password = \"invented\"\n  private_key_file = ${certdir}/a.key\n }\n}\n", false},
		"password before":      {"eap {\n tls-config a {\n  private_key_password = invented certificate_file = ${certdir}/a.crt\n  private_key_file = ${certdir}/a.key\n }\n}\n", false},
		"one line":             {"eap { tls-config a { private_key_password = invented, private_key_file = ${certdir}/a.key, certificate_file = ${certdir}/a.crt } }\n", false},
		"open quote":           {"eap {\n tls-config a {\n  certificate_file = \"${certdir}/a.crt private_key_password = invented\n  private_key_file = ${certdir}/a.key\n }\n}\n", false},
	} {
		root := hostRoot(t, m, map[string]string{eap: c.text, "/etc/freeradius/3.0/certs/a.crt": "@cert:a", "/etc/freeradius/3.0/certs/a.key": "@key:a",
			"/etc/freeradius/3.0/clients.conf": "client ap { ipaddr = 192.0.2.1 secret = invented }\nclient b {\n secret = invented\n}\n",
			"/etc/freeradius/3.0/radiusd.conf": "confdir = /etc/freeradius/3.0\ncertdir = ${confdir}/certs\n$INCLUDE clients.conf\nmodules {\n $INCLUDE mods-enabled/\n}\n"})
		found, _ := inspect(t.Context(), &Reader{Root: root}, Lookup("freeradius"), nil)
		result := fmt.Sprintf("%+v %v", found.Uses, found.Reasons)
		if strings.Contains(result, "invented") {
			t.Errorf("%s: a secret reached the result: %s", name, result)
		}
		if c.read && (len(found.Uses) != 1 || found.Uses[0].State != StateRead || !strings.HasSuffix(found.Uses[0].Key, "/a.key")) {
			t.Errorf("%s: %s", name, result)
		}
	}
}

// A password can stand on the same line as the path of the keystore.
// A quoted value can hold line breaks. An item made only of them was empty
// after trimming and stopped the agent.
func TestLineBreaksEndAList(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	for value, want := range map[string]int{"a.crt": 1, "a.crt, \n": 1, "a.crt \r\n, b.crt": 1, "a.crt,\nb.crt": 1, "\n": 0, ",": 0, "": 0} {
		root := hostRoot(t, m, map[string]string{"/etc/swanctl/x509/a.crt": "@cert:a", "/etc/swanctl/x509/b.crt": "@cert:b",
			"/etc/swanctl/swanctl.conf": "connections {\n a {\n  local {\n   certs = \"" + value + "\"\n  }\n }\n}\n"})
		found, _ := inspect(t.Context(), &Reader{Root: root}, Lookup("strongswan"), nil)
		if len(found.Uses) != want {
			t.Errorf("%q: %+v", value, found.Uses)
		}
	}
}

func TestJenkinsPasswordStaysInTheFile(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	const dropIn, shell = "/etc/systemd/system/jenkins.service.d/override.conf", "/etc/default/jenkins"
	for _, c := range []struct {
		file, text string
		found      bool
	}{
		{dropIn, `Environment="JENKINS_HTTPS_KEYSTORE=/a.jks" "JENKINS_HTTPS_KEYSTORE_PASSWORD=invented"`, true},
		{dropIn, `Environment="JENKINS_HTTPS_KEYSTORE_PASSWORD=invented" "JENKINS_HTTPS_KEYSTORE=/a.jks"`, true},
		{dropIn, `Environment=JENKINS_HTTPS_KEYSTORE=/a.jks JENKINS_HTTPS_KEYSTORE_PASSWORD=invented`, true},
		{dropIn, "Environment = 'JENKINS_HTTPS_KEYSTORE=/a.jks' \\\n  'JENKINS_HTTPS_KEYSTORE_PASSWORD=invented'", true},
		{dropIn, `Environment="JENKINS_HTTPS_KEYSTORE=/a.jks JENKINS_HTTPS_KEYSTORE_PASSWORD=invented`, false},
		{dropIn, `# Environment="JENKINS_HTTPS_KEYSTORE=/a.jks"`, false},
		{shell, `export JENKINS_HTTPS_KEYSTORE="/a.jks" JENKINS_HTTPS_KEYSTORE_PASSWORD='invented'`, true},
		{shell, `JENKINS_HTTPS_KEYSTORE=/a.jks;JENKINS_HTTPS_KEYSTORE_PASSWORD=invented`, false},
		{shell, `JENKINS_HTTPS_KEYSTORE=/a.jks&&JENKINS_HTTPS_KEYSTORE_PASSWORD=invented`, false},
	} {
		found, _ := inspect(t.Context(), &Reader{Root: hostRoot(t, m, map[string]string{c.file: c.text + "\n", "/a.jks": "@jks:a"})}, Lookup("jenkins"), nil)
		result := fmt.Sprintf("%+v", found.Uses)
		if strings.Contains(result, "invented") || slices.ContainsFunc(found.Uses, func(u Use) bool { return u.Cert == "/a.jks" && u.State == StateRead }) != c.found {
			t.Errorf("%s: %s, reasons %v", c.text, result, found.Reasons)
		}
	}
}

func TestSecretVariablesStayInTheFile(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	for _, c := range []struct {
		id, file, text string
		resolved       bool
	}{
		{"apache", "/etc/apache2/apache2.conf", "Define TLS /etc/tls-example\nDefine NAME ${TLS}/a\nSSLCertificateFile ${NAME}.crt\nSSLCertificateKeyFile ${TLS}/a.key\n", true},
		{"apache", "/etc/apache2/apache2.conf", "Define SITE invented\nSSLCertificateFile /etc/${SITE}/a.crt\n", false},
		{"apache", "/etc/apache2/apache2.conf", "Define DB_PASSWORD /invented\nSSLCertificateFile /etc${DB_PASSWORD}/a.crt\n", false},
		{"apache", "/etc/apache2/apache2.conf", "Define HSM_PIN /invented\nDefine DIR ${HSM_PIN}\nSSLCertificateFile /etc${DIR}/a.crt\n", false},
		{"postfix", "/etc/postfix/main.cf", "tls_dir = /etc/tls-example\nsmtpd_tls_cert_file = $tls_dir/a.crt\nsmtpd_tls_key_file = ${tls_dir}/a.key\n", true},
		{"postfix", "/etc/postfix/main.cf", "relay_secret = /invented\nsmtpd_tls_cert_file = $relay_secret/a.crt\n", false},
		{"postfix", "/etc/postfix/main.cf", "relay = invented\nsmtpd_tls_cert_file = /etc/$(relay)/a.crt\nsmtpd_tls_key_file = /etc/$relay\n", false},
		{"exim", "/etc/exim/exim.conf", "TLSDIR = /etc/tls-example\ntls_certificate = TLSDIR/a.crt\ntls_privatekey = TLSDIR/a.key\n", true},
		{"exim", "/etc/exim/exim.conf", "SQLPW = invented\ntls_certificate = /etc/SQLPW/a.crt\n", false},
		{"exim", "/etc/exim/exim.conf", "API_TOKEN = /invented\ntls_certificate = /etcAPI_TOKEN/a.crt\n", false},
	} {
		found, _ := inspect(t.Context(), &Reader{Root: hostRoot(t, m, pair(map[string]string{c.file: c.text}))}, Lookup(c.id), nil)
		result := fmt.Sprintf("%+v", found.Uses)
		if strings.Contains(result, "invented") || len(found.Uses) != 1 || (found.Uses[0].Cert == c1) != c.resolved || slices.Contains(found.Reasons, ReasonVariable) == c.resolved {
			t.Errorf("%s, %q: %s, reasons %v", c.id, c.text, result, found.Reasons)
		}
	}
	text := "Define K \"/-----BEGIN PRIVATE KEY-----invented\"\nSSLCertificateFile " + c1 + "\nSSLCertificateKeyFile ${K}\n"
	found, _ := inspect(t.Context(), &Reader{Root: hostRoot(t, m, pair(map[string]string{"/etc/apache2/apache2.conf": text}))}, Lookup("apache"), nil)
	if len(found.Uses) != 1 || found.Uses[0].Key != "" || !found.Uses[0].KeyUnknown || !slices.Contains(found.Reasons, ReasonSource) {
		t.Errorf("a key in a variable: %+v", found)
	}
}

// The work for one file is bounded by the size of the document that it builds.
func TestNestedConfigurationsAreBounded(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	name := strings.Repeat("n", 100)
	var defines strings.Builder // 1 MiB that would become more than 200 MiB of variables
	defines.WriteString("Define A /" + strings.Repeat("a", 4080) + "\n")
	for i := 0; defines.Len() < maxConfigBytes; i++ {
		fmt.Fprintf(&defines, "Define v%d ${A}x\n", i)
	}
	for _, c := range []struct{ id, text string }{
		{"nginx", strings.Repeat("a{", 2000) + strings.Repeat("x;", 200)},
		{"nginx", strings.Repeat(name+" {", 2000) + strings.Repeat("x;", 200)},
		{"nginx", strings.Repeat("a{}", maxSettings+10)},
		{"apache", strings.Repeat("<a>\n", 2000) + strings.Repeat("x y\n", 200)},
		{"apache", strings.Repeat("<a>\n</a>\n", maxSettings+10)},
		{"tomcat", strings.Repeat("<a>", 2000) + strings.Repeat("<b x=\"1\"/>", 200)},
		{"tomcat", strings.Repeat("<"+name+">", 2000)},
		{"envoy", strings.Repeat("[", 200) + strings.Repeat("]", 200)},
		{"envoy", strings.Repeat("{a: ", 200) + "1" + strings.Repeat("}", 200)},
		{"grafana", "[" + strings.Repeat("n", maxName+1) + "]\nx = 1\n"},
		{"apache", defines.String()[:maxConfigBytes]},
	} {
		s := &scan{ctx: t.Context(), files: &Reader{Root: hostRoot(t, m, map[string]string{"/c": c.text}), ctx: t.Context()}, service: Lookup(c.id), format: Lookup(c.id).Format,
			defined: map[string]string{}, seen: map[string]bool{}, doc: document{groups: []group{{parent: -1}}}}
		s.load("/c", 0, 0)
		size, deepest := 0, 0
		for _, g := range s.doc.groups {
			size, deepest = size+len(g.path), max(deepest, g.depth)
		}
		for _, x := range s.doc.settings {
			size += len(x.path)
		}
		if !slices.Contains(s.reasons, ReasonLimit) || deepest > maxNesting || len(s.doc.groups) > maxSettings+1 || size > 2*maxSettings {
			t.Errorf("%s, %.20q: %d groups, depth %d, %d bytes of names, %v", c.id, c.text, len(s.doc.groups), deepest, size, s.reasons)
		}
		size = 0
		for name, value := range s.defined {
			size += len(name) + len(value)
		}
		if size > maxConfigBytes {
			t.Errorf("%s, %.20q: %d bytes of variables", c.id, c.text, size)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		s.ctx, s.files.ctx, s.reasons, s.doc, s.defined = ctx, ctx, nil, document{groups: []group{{parent: -1}}}, map[string]string{}
		s.parse([]byte(c.text), "/c", 0, 0)
		if len(s.doc.groups) != 1 || len(s.doc.settings) != 0 || len(s.defined) != 0 || !slices.Equal(s.reasons, []string{ReasonLimit}) {
			t.Errorf("%s: %d groups after the time was up, %v", c.id, len(s.doc.groups), s.reasons)
		}
	}
}

func TestReaderBounds(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	root := hostRoot(t, m, map[string]string{"/small": "0123456789", "/big": strings.Repeat("x", 100), "/dir/x": "x", "/proc/1/environ": "x", "/proc/1/cmdline": strings.Repeat("x", maxCommandLine+1), "/sys/x": "x", "/dev/x": "x"})
	for _, name := range []string{"/proc/1/environ", "/proc/1/cmdline", "/sys/x", "/dev/x", "/dir/../proc/1/environ", "relative", "/a\x00b"} {
		r := &Reader{Root: root}
		if _, _, err := r.read(name, 1000); !errors.Is(err, errRefused) || r.bytes != 0 {
			t.Errorf("read %s: %v", name, err)
		}
	}
	for _, name := range []string{"/proc", "/proc/1", "/sys", "/dev"} {
		if _, _, err := (&Reader{Root: root}).list(name); !errors.Is(err, errRefused) {
			t.Errorf("list %s: %v", name, err)
		}
	}
	if _, err := (&Reader{Root: root}).commandLine(1); !errors.Is(err, errLimit) {
		t.Errorf("long command line: %v", err)
	}

	// The file is replaced between the examination of its path and the open.
	swapped := func(target string) *Reader {
		return &Reader{Root: root, Open: func(string, bool) (*os.File, error) { return os.Open(filepath.Join(root, target)) }}
	}
	if _, _, err := swapped("big").read("/small", 50); !errors.Is(err, errLimit) {
		t.Errorf("a larger file after the check: %v", err)
	}
	if _, _, err := swapped("dir").read("/small", 50); !errors.Is(err, errRefused) {
		t.Errorf("a directory after the check: %v", err)
	}
	if _, _, err := swapped("small").list("/dir"); !errors.Is(err, errRefused) {
		t.Errorf("a file instead of a directory: %v", err)
	}

	r := &Reader{Root: root}
	if data, _, err := r.read("/small", 10); err != nil || string(data) != "0123456789" || r.bytes != 10 {
		t.Errorf("read %q, %d bytes counted, %v", data, r.bytes, err)
	}
	r.bytes = maxBytes - 9
	if _, _, err := r.read("/small", 1000); !errors.Is(err, errLimit) || r.bytes != maxBytes-9 {
		t.Errorf("the rest of the budget: %v, %d", err, r.bytes)
	}
	// A file that grows while it is read costs what was read and no more.
	r = &Reader{Root: root}
	if data, err := r.take(strings.NewReader(strings.Repeat("x", 100)), 10); err != nil || len(data) != 11 || r.bytes != 11 {
		t.Errorf("growing file: %d bytes, %d counted, %v", len(data), r.bytes, err)
	}
	if data, err := r.take(strings.NewReader("x"), -2); !errors.Is(err, errRefused) || len(data) != 0 {
		t.Errorf("negative size: %d bytes, %v", len(data), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r = &Reader{Root: root, ctx: ctx}
	_, _, readErr := r.read("/small", 10)
	_, _, listErr := r.list("/dir")
	_, commandErr := r.commandLine(1)
	for _, err := range []error{readErr, listErr, commandErr} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("read after the time was up: %v", err)
		}
	}
}

func TestDeliveryIsOfferedOnlyWithACheckAndKnownCommands(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ id, unit, want string }{
		{"nginx", "nginx.service", ""}, {"openresty", "openresty.service", ""}, {"angie", "angie.service", ""}, {"haproxy", "", ""},
		{"haproxy", "haproxy.service", ""}, {"haproxy", "haproxy@web.service", BlockUnit}, {"caddy", "caddy-api.service", BlockUnit},
		{"postfix", "postfix@-.service", BlockUnit}, {"prometheus", "node_exporter.service", BlockUnit}, {"cockpit", "cockpit.service", BlockUnit},
		{"mysql", "mariadb.service", ""}, {"freeradius", "", ""}, {"freeradius", "radiusd.service", ""}, {"openvpn", "", ""}, {"openvpn", "openvpn-server@a.service", ""}, {"strongswan", "", ""}, {"strongswan", "strongswan-swanctl.service", ""}, {"strongswan", "strongswan-starter.service", BlockUnit},
		{"zabbix-server", "zabbix-server.service", ""}, {"zabbix-agent", "zabbix-agent.service", ""},
		{"gitlab", "gitlab-runsvdir.service", ""}, {"harbor", "", BlockContainer}, {"containers", "", ""}, {"containers", "docker.service", BlockContainer}, {"containers", "podman.service", BlockContainer}, {"proxmox", "pveproxy.service", BlockAdapter},
	} {
		if got := Lookup(c.id).Refusal(c.unit); got != c.want {
			t.Errorf("%s, %s: %q, want %q", c.id, c.unit, got, c.want)
		}
	}
	for _, test := range Lookup("freeradius").Delivery.Tests {
		if test[0] != "/usr/sbin/runuser" || test[1] != "-u" || test[2] == "root" {
			t.Errorf("FreeRADIUS loads its modules as root: %v", test)
		}
	}
	m := &maker{t: t, made: map[string]issued{}}
	// Zabbix presents the certificate only where it listens and accepts one.
	tlsFiles := "TLSCertFile=/etc/tls-example/a.crt\nTLSKeyFile=/etc/tls-example/a.key\n"
	for _, c := range []struct {
		id, file, text string
		checked        bool
	}{
		{"zabbix-server", "zabbix_server", "", true}, {"zabbix-server", "zabbix_server", "HANodeName=node-1\n", false}, {"zabbix-server", "zabbix_server", "HANodeName=\n", true},
		{"zabbix-server", "zabbix_server", "HANodeName=${NODE}\n", false}, {"zabbix-server", "zabbix_server", "StartTrappers=0\n", false}, {"zabbix-proxy", "zabbix_proxy", "TLSAccept=psk\n", true},
		{"zabbix-agent", "zabbix_agentd", "Server=192.0.2.1\nTLSAccept=unencrypted, cert\n", true}, {"zabbix-agent", "zabbix_agentd", "Server=192.0.2.1\n", false},
		{"zabbix-agent", "zabbix_agentd", "Server=192.0.2.1\nTLSAccept=psk\n", false}, {"zabbix-agent", "zabbix_agentd", "Server=192.0.2.1\nTLSAccept=cert\nStartAgents=0\n", false},
		{"zabbix-agent2", "zabbix_agent2", "Server=192.0.2.1\nTLSAccept=cert\n", true}, {"zabbix-agent2", "zabbix_agent2", "TLSAccept=cert\n", false},
	} {
		root := hostRoot(t, m, pair(map[string]string{"/etc/zabbix/" + c.file + ".conf": c.text + tlsFiles}))
		found, _ := inspect(t.Context(), &Reader{Root: root}, Lookup(c.id), nil)
		if len(found.Uses) != 1 || found.Uses[0].Cert != c1 || found.Uses[0].NoCheck == c.checked {
			t.Errorf("%s with %q: %+v", c.id, c.text, found.Uses)
		}
	}
	for _, s := range Catalogue() {
		if s.Delivery != nil && s.Delivery.Probe == linuxbinding.ZabbixTLS && (len(s.Units) != 1 || !linuxbinding.ZabbixUnit(s.Units[0])) {
			t.Errorf("%s: the check does not accept its units", s.ID)
		}
	}
	for id, file := range map[string]struct{ name, text string }{
		"elasticsearch": {"/etc/elasticsearch/elasticsearch.yml", "xpack.security.http.ssl.certificate: /etc/tls-example/a.crt\nxpack.security.transport.ssl.certificate: /etc/tls-example/b.crt\n"},
		"opensearch":    {"/etc/opensearch/opensearch.yml", "plugins.security.ssl.transport.pemcert_filepath: /etc/tls-example/b.crt\nplugins.security.ssl.http.pemcert_filepath: /etc/tls-example/a.crt\n"},
	} {
		found, _ := inspect(t.Context(), &Reader{Root: hostRoot(t, m, pair(map[string]string{file.name: file.text}))}, Lookup(id), nil)
		if len(found.Uses) != 2 || found.Uses[0].Cert != c1 || found.Uses[0].NoCheck || found.Uses[1].Cert != c2 || !found.Uses[1].NoCheck {
			t.Errorf("%s: the certificate between the nodes is not told apart: %+v", id, found.Uses)
		}
	}
}

func TestContainersAreIdentified(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	docker := func(name, state, config, mounts, ports string) string {
		return `{"ID":"x","Name":"` + name + `","State":{` + state + `},"Config":{"Env":["PASSWORD=invented"],` + config + `"Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web","traefik.auth":"invented"}},` +
			`"MountPoints":{` + mounts + `},"NetworkSettings":{"Ports":{` + ports + `}}}`
	}
	const running, dir = `"Running":true`, `"/tls":{"Type":"bind","Source":"/srv/a"}`
	long := strings.Repeat("a", 84)
	for label, tt := range map[string]struct {
		text                     string
		unit, blocker, key, show string
		port                     int
	}{
		"running":        {docker("/web", running, "", dir, `"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"9443"}],"80/tcp":[{"HostPort":"80"}]`), "vernimp-container@web.service", "", "/srv/a/a.key", "web", 9443},
		"stopped":        {docker("/web", "", "", dir, ""), "vernimp-container@web.service", BlockContainerState, "/srv/a/a.key", "web", 0},
		"paused":         {docker("/web", `"Running":true,"Paused":true`, "", dir, ""), "vernimp-container@web.service", BlockContainerState, "/srv/a/a.key", "web", 0},
		"long name":      {docker("/"+long, running, "", dir, ""), "", BlockContainerName, "/srv/a/a.key", long, 0},
		"control sign":   {docker(`/-we\u001bb/x`, running, "", dir, ""), "", BlockContainerName, "/srv/a/a.key", "we_b_x", 0},
		"endless name":   {docker("/"+strings.Repeat("b", 5000), running, "", dir, ""), "", BlockContainerName, "/srv/a/a.key", strings.Repeat("b", 128), 0},
		"no name":        {docker("", running, "", dir, ""), "", BlockContainerName, "/srv/a/a.key", "unnamed", 0},
		"Harbor":         {docker("/nginx", running, `"Image":"goharbor/nginx-photon:v2",`, dir, ""), "vernimp-container@nginx.service", BlockContainerCopy, "/srv/a/a.key", "nginx", 0},
		"slow to stop":   {docker("/web", running, `"StopTimeout":16,`, dir, ""), "vernimp-container@web.service", BlockContainerStop, "/srv/a/a.key", "web", 0},
		"file alone":     {docker("/web", running, "", `"/tls/a.crt":{"Type":"bind","Source":"/srv/a/a.crt"}`, `"9000/tcp":[{"HostPort":"9000"}]`), "vernimp-container@web.service", "", "", "web", 9000},
		"key is covered": {docker("/web", running, "", dir+`,"/tls/a.key":{"Type":"volume","Source":"/v"}`, ""), "vernimp-container@web.service", "", "", "web", 0},
	} {
		root := hostRoot(t, m, map[string]string{"/var/lib/docker/containers/1/config.v2.json": tt.text, "/srv/a/a.crt": "@cert:a", "/srv/a/a.key": "@key:a"})
		found, _ := inspect(t.Context(), &Reader{Root: root}, Lookup("containers"), nil)
		if len(found.Uses) != 1 || found.Uses[0].Origin == nil {
			t.Errorf("%s: %+v", label, found)
			continue
		}
		u := found.Uses[0]
		if u.Origin.Unit != tt.unit || u.Origin.Blocker != tt.blocker || u.Key != tt.key || u.Container != tt.show || u.Port != tt.port || u.Origin.Project != "shop" || u.Origin.Service != "web" {
			t.Errorf("%s: %+v, %+v", label, u, *u.Origin)
		}
	}
	// Two containers with the same mount stay two places.
	root := hostRoot(t, m, map[string]string{"/var/lib/docker/containers/1/config.v2.json": docker("/web", running, "", dir, ""), "/var/lib/docker/containers/2/config.v2.json": docker("/mail", running, "", dir, ""),
		"/etc/containers/systemd/web.container": "[Container]\nVolume=/srv/a:/tls\nPublishPort=192.0.2.1:8443:443/tcp\n", "/etc/containers/systemd/many@.container": "[Container]\nVolume=/srv/a:/tls\n",
		"/srv/a/a.crt": "@cert:a", "/srv/a/a.key": "@key:a"})
	found, _ := inspect(t.Context(), &Reader{Root: root}, Lookup("containers"), nil)
	var units []string
	for _, u := range found.Uses {
		units = append(units, u.Origin.Unit+" "+u.Origin.Blocker+" "+strconv.Itoa(u.Port))
	}
	slices.Sort(units)
	if want := []string{" container_name 0", "vernimp-container@mail.service  0", "vernimp-container@web.service  0", "web.service  8443"}; !slices.Equal(units, want) {
		t.Errorf("places: %q", units)
	}
}

// "openssl req -x509" marks the first certificate of a service as a CA. It is
// named as the one of the service if a key belongs to it, and other CAs are not.
func TestOwnCertificateOfAServiceIsNamed(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	const separate, combined = "server { ssl_certificate /srv/a/a.crt; ssl_certificate_key /srv/a/a.key; }", "frontend a\n  bind :443 ssl crt /srv/a/a.crt\n"
	const mount = "[Container]\nVolume=/srv/a:/tls\n"
	for label, tt := range map[string]struct {
		id, file, text, cert, key, state string
	}{
		"nginx":                                {"nginx", "/etc/nginx/nginx.conf", separate, "@cert:ca", "@key:ca", StateRead},
		"nginx before its chain":               {"nginx", "/etc/nginx/nginx.conf", separate, "@cert:ca+@cert:a", "@key:ca", StateIssuer},
		"nginx without the key":                {"nginx", "/etc/nginx/nginx.conf", separate, "@cert:ca", "", StateIssuer},
		"haproxy":                              {"haproxy", "/etc/haproxy/haproxy.cfg", combined, "@cert:ca+@key:ca", "", StateRead},
		"haproxy before its chain":             {"haproxy", "/etc/haproxy/haproxy.cfg", combined, "@cert:ca+@key:ca+@cert:a", "", StateIssuer},
		"haproxy without the key":              {"haproxy", "/etc/haproxy/haproxy.cfg", combined, "@cert:ca", "", StateIssuer},
		"container":                            {"containers", "/etc/containers/systemd/web.container", mount, "@cert:ca", "@key:ca", StateRead},
		"nginx with a missing separate key":    {"nginx", "/etc/nginx/nginx.conf", separate, "@cert:ca+@key:ca", "", StateIssuer},
		"nginx with a directory as its key":    {"nginx", "/etc/nginx/nginx.conf", separate, "@cert:ca", "directory", StateIssuer},
		"a directory beside a key in the file": {"nginx", "/etc/nginx/nginx.conf", separate, "@cert:ca+@key:ca", "directory", StateIssuer},
		"nginx with a key in a token":          {"nginx", "/etc/nginx/nginx.conf", strings.Replace(separate, "/srv/a/a.key", "engine:pkcs11:invented", 1), "@cert:ca+@key:ca", "", StateIssuer},
		"nginx with both in one file":          {"nginx", "/etc/nginx/nginx.conf", strings.Replace(separate, "a.key", "a.crt", 1), "@cert:ca+@key:ca", "", StateRead},
		"trusted root in container":            {"containers", "/etc/containers/systemd/web.container", mount, "@cert:ca", "", ""},
	} {
		files := map[string]string{tt.file: tt.text, "/srv/a/a.crt": tt.cert}
		if tt.key == "directory" {
			files["/srv/a/a.key/x"] = "x"
		} else if tt.key != "" {
			files["/srv/a/a.key"] = tt.key
		}
		found, _ := inspect(t.Context(), &Reader{Root: hostRoot(t, m, files)}, Lookup(tt.id), nil)
		if tt.state == "" {
			if len(found.Uses) != 0 {
				t.Errorf("%s: %+v", label, found.Uses)
			}
		} else if len(found.Uses) != 1 || found.Uses[0].State != tt.state || found.Uses[0].Leaf == nil {
			t.Errorf("%s: %+v", label, found.Uses)
		}
	}
	if got, _ := (&Reader{Root: hostRoot(t, m, map[string]string{"/a.jks": "@jks:ca"})}).readMaterial("/a.jks"); !got.own || !got.hasKey {
		t.Errorf("Java keystore: %+v", got)
	}
}

// A key usage, if there is one, has to fit a TLS service and no CA.
func TestSelfSignedNeedsAUsageForAService(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		use  x509.KeyUsage
		none bool // the extension exists and names no use
		want bool
	}{
		{"no extension", 0, false, true},
		{"empty extension", 0, true, false},
		{"signature", x509.KeyUsageDigitalSignature, false, true},
		{"key encipherment", x509.KeyUsageKeyEncipherment, false, true},
		{"key agreement", x509.KeyUsageKeyAgreement, false, true},
		{"content commitment", x509.KeyUsageContentCommitment, false, false},
		{"data encipherment", x509.KeyUsageDataEncipherment, false, false},
		{"certificates", x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, false, false},
		{"revocation lists", x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign, false, false},
	} {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "own.example.test"}, NotBefore: time.Unix(1790000000, 0),
			NotAfter: time.Unix(1800000000, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: tt.use}
		if tt.none {
			template.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 15}, Critical: true, Value: []byte{3, 2, 7, 0}}}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if got := SelfSigned(cert); got != tt.want {
			t.Errorf("%s: %t", tt.name, got)
		}
	}
}

func TestMountedFollowsTheDeepestMount(t *testing.T) {
	t.Parallel()
	for label, tt := range map[string]struct {
		mounts []Mount
		want   bool
	}{
		"directory":           {[]Mount{{"/srv/a", "/tls"}}, true},
		"file":                {[]Mount{{"/srv/a/x.pem", "/tls/x.pem"}}, true},
		"whole host":          {[]Mount{{"/", "/host"}}, true},
		"similar name":        {[]Mount{{"/srv/a/x.pe", "/tls"}, {"/srv/ab", "/tls2"}}, false},
		"covered":             {[]Mount{{"/srv/a", "/tls"}, {"", "/tls/x.pem"}}, false},
		"covered directory":   {[]Mount{{"/srv", "/data"}, {"/other", "/data/a"}}, false},
		"other place covered": {[]Mount{{"/srv/a", "/tls"}, {"", "/tls/y.pem"}}, true},
		"second mount":        {[]Mount{{"/srv", "/data"}, {"", "/data/a"}, {"/srv/a/x.pem", "/x.pem"}}, true},
		"nothing":             {nil, false},
	} {
		if got := Mounted("/srv/a/x.pem", tt.mounts); got != tt.want {
			t.Errorf("%s: %t", label, got)
		}
	}
}

// The agent finds the socket of MySQL or MariaDB in the server groups, also in
// another group than the certificate. The socket of a client group does not
// count, and a delivery is offered for the three single units only.
func TestMySQLSocketFromTheServerGroups(t *testing.T) {
	t.Parallel()
	m := &maker{t: t, made: map[string]issued{}}
	for name, c := range map[string]struct{ text, want string }{
		"same group":    {"[mysqld]\nsocket = /run/db/a.sock\nssl_cert = " + c1 + "\nssl_key = " + k1 + "\n", "/run/db/a.sock"},
		"other group":   {"[client]\nsocket = /run/client.sock\n[mariadb]\nsocket=/run/db/b.sock\n[mysqld]\nssl-cert = " + c1 + "\nssl-key = " + k1 + "\n", "/run/db/b.sock"},
		"client only":   {"[client]\nsocket = /run/client.sock\n[mysqld]\nssl_cert = " + c1 + "\nssl_key = " + k1 + "\n", ""},
		"relative path": {"[mysqld]\ndatadir = /srv/db\nsocket = db.sock\nssl_cert = " + c1 + "\nssl_key = " + k1 + "\n", "/srv/db/db.sock"},
		// The paths of the certificate can come from SET PERSIST.
		"socket alone": {"[mysqld]\nsocket = /run/db/c.sock\n", "/run/db/c.sock"},
	} {
		root := hostRoot(t, m, pair(map[string]string{"/etc/mysql/my.cnf": c.text}))
		found := Inspect(t.Context(), &Reader{Root: root}, Lookup("mysql"), nil)
		if found.Socket != c.want || strings.Contains(c.text, c1) != (len(found.Uses) == 1 && found.Uses[0].Cert == c1) {
			t.Errorf("%s: %+v", name, found)
		}
	}
	d := Lookup("mysql").Delivery
	if !d.Unchecked() || d.Action != "reload" || d.Local != LocalMySQL || len(d.Activate) != 0 {
		t.Errorf("delivery %+v", d)
	}
}
