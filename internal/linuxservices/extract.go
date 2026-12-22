package linuxservices

import (
	"bytes"
	"path"
	"slices"
	"strings"
)

// The functions here cover services whose certificate settings are not a
// simple "name, value" pair. Each works on the parsed document.

// haproxyCertificates reads crt and crt-list of bind lines, crt-store sections
// and directories of combined PEM files. Certificates of server lines are
// client certificates and are left out.
func haproxyCertificates(s *scan) {
	base, keyBase := "", ""
	for _, x := range s.doc.settings {
		switch {
		case x.name == "crt-base" && len(x.values) > 0:
			base = x.values[0]
		case x.name == "key-base" && len(x.values) > 0:
			keyBase = x.values[0]
		}
	}
	in := func(dir, name string) (string, bool) {
		if strings.HasPrefix(name, "@") {
			s.note(ReasonSource) // a certificate of a crt-store, reported there
			return "", false
		}
		return s.file(name, func() string { return dir })
	}
	load := func(x setting, name string, names []string, port int) {
		info, err := s.files.resolve(name)
		if err != nil || !info.Dir {
			key := ""
			if info, err := s.files.resolve(name + ".key"); err == nil && !info.Dir {
				key = name + ".key"
			}
			s.finish(Use{Config: x.file, Line: x.line, Cert: name, Key: key, Names: names, Port: port})
			return
		}
		entries, cut, err := s.files.list(name)
		if err != nil {
			s.failed(err)
			return
		}
		if cut {
			s.note(ReasonLimit)
		}
		for _, entry := range entries {
			if entry[0] == '.' || slices.Contains([]string{".issuer", ".ocsp", ".sctl", ".key"}, path.Ext(entry)) {
				continue
			}
			file := path.Join(name, entry)
			if info, err := s.files.resolve(file); err == nil && !info.Dir {
				key := ""
				if slices.Contains(entries, entry+".key") {
					key = file + ".key"
				}
				s.finish(Use{Config: x.file, Line: x.line, Cert: file, Key: key, Port: port})
			}
		}
	}
	for _, x := range s.doc.settings {
		if s.stopped() {
			return
		}
		section := s.doc.groups[x.group].name
		switch {
		case x.name == "bind":
			port := 0
			if len(x.values) > 0 {
				port = lastPort(x.values[0])
			}
			for i := 0; i+1 < len(x.values); i++ {
				switch x.values[i] {
				case "crt":
					if name, ok := in(base, x.values[i+1]); ok {
						load(x, name, nil, port)
					}
				case "crt-list":
					list, ok := s.file(x.values[i+1], func() string { return "" })
					if !ok {
						continue
					}
					data, _, err := s.files.read(list, maxConfigBytes)
					if err != nil {
						s.failed(err)
						continue
					}
					if bytes.Contains(data, []byte("-----BEGIN")) {
						s.note(ReasonSyntax) // a PEM file, and its lines would look like file names
						clear(data)
						continue
					}
					for number, line := range strings.Split(string(data), "\n") {
						if at := commentStart(line); at >= 0 {
							line = line[:at]
						}
						words := strings.Fields(line)
						if len(words) == 0 {
							continue
						}
						if name, ok := in(base, words[0]); ok {
							var names []string
							for _, w := range words[1:] {
								if w = strings.ToLower(w); validName(w) && len(names) < 4 {
									names = append(names, w)
								}
							}
							load(setting{file: list, line: number + 1}, name, names, port)
						}
					}
					clear(data)
				}
			}
		case section == "crt-store" && x.name == "load":
			var cert, key string
			keyOK := true
			for i := 0; i+1 < len(x.values); i += 2 {
				switch x.values[i] {
				case "crt":
					cert, _ = in(base, x.values[i+1])
				case "key":
					key, keyOK = in(keyBase, x.values[i+1])
				}
			}
			if cert != "" {
				s.finish(Use{Config: x.file, Line: x.line, Cert: cert, Key: key, KeyUnknown: !keyOK})
			}
		}
	}
}

// caddyCertificates reads "tls <cert> <key>". Every other form means that
// Caddy obtains the certificate itself.
func caddyCertificates(s *scan) {
	for _, x := range s.doc.settings {
		if x.name != "tls" || len(x.values) != 2 {
			continue
		}
		cert, ok := s.location(x.values[0], x.file)
		key, okKey := "", false
		if ok { // otherwise the second word can be the rest of the first value
			key, okKey = s.location(x.values[1], x.file)
		}
		u := Use{Config: x.file, Line: x.line, Cert: cert, Key: key, KeyUnknown: !okKey}
		for g := x.group; g > 0; g = s.doc.groups[g].parent {
			for _, address := range append([]string{s.doc.groups[g].name}, s.doc.groups[g].args...) {
				address = strings.TrimSuffix(strings.TrimPrefix(address, "https://"), ",")
				if port := lastPort(address); port != 0 && strings.Contains(address, ":") {
					u.Port = port
				}
				host, _, _ := strings.Cut(address, ":")
				if validName(host) && len(u.Names) < 4 {
					u.Names = append(u.Names, host)
				}
			}
		}
		if !ok {
			u.State, u.Layout = StateUnresolved, LayoutUnknown
			s.append(u)
			continue
		}
		s.finish(u)
	}
}

// traefikResolvers notes certificates that Traefik obtains and stores itself.
func traefikResolvers(s *scan) {
	if slices.ContainsFunc(s.doc.settings, func(x setting) bool { return strings.HasPrefix(strings.ToLower(x.path), "certificatesresolvers.") }) {
		s.note(ReasonSource)
	}
}

func envoySecrets(s *scan) {
	if slices.ContainsFunc(s.doc.settings, func(x setting) bool { return strings.Contains(x.path, "tls_certificate_sds_secret_configs") }) {
		s.note(ReasonSource)
	}
}

// postfixChainFiles reads smtpd_tls_chain_files: each key comes before its
// certificate chain, in one file or in two.
func postfixChainFiles(s *scan) {
	for i := len(s.doc.settings) - 1; i >= 0; i-- {
		x := s.doc.settings[i]
		if x.name != "smtpd_tls_chain_files" {
			continue
		}
		key := ""
		for _, name := range s.items(x.values[0]) {
			file, ok := s.location(name, x.file)
			if !ok {
				continue
			}
			m, _ := s.files.readMaterial(file)
			if m.hasKey && m.leaf == nil {
				key = file
				continue
			}
			s.finish(Use{Config: x.file, Line: x.line, Cert: file, Key: key})
			key = ""
		}
		return
	}
}

// sambaDefault adds the certificate a domain controller creates and uses when
// smb.conf names none.
func sambaDefault(s *scan) {
	role := strings.ToLower(s.setting("server role"))
	if role != "active directory domain controller" && role != "domain controller" && role != "dc" || isOff(s.setting("tls enabled")) || s.setting("tls certfile") != "" {
		return
	}
	s.finish(Use{Cert: "/var/lib/samba/private/tls/cert.pem", Key: "/var/lib/samba/private/tls/key.pem"})
}

// openvpnInline notes certificates written into the configuration itself.
func openvpnInline(s *scan) {
	if slices.ContainsFunc(s.doc.settings, func(x setting) bool { return x.name == "<cert>" }) {
		s.note(ReasonSource)
	}
}

// swanctlCertificates resolves local certificate names. strongSwan finds the
// key by content, so its file is not known here.
func swanctlCertificates(s *scan) {
	for _, x := range s.doc.settings {
		if x.name != "certs" || !strings.HasPrefix(s.doc.groups[x.group].name, "local") {
			continue
		}
		for _, name := range s.items(x.values...) {
			if name, ok := s.file(name, func() string { return path.Join(s.base, "x509") }); ok {
				s.finish(Use{Config: x.file, Line: x.line, Cert: name})
			}
		}
	}
}

// miniservCertificate reads Webmin's own server. keyfile holds both parts
// unless certfile is set.
func miniservCertificate(s *scan) {
	if value := s.setting("ssl"); value != "1" {
		return
	}
	byFile := map[string][2]setting{}
	var order []string
	for _, x := range s.doc.settings {
		if x.name != "keyfile" && x.name != "certfile" {
			continue
		}
		pair, seen := byFile[x.file]
		if !seen {
			order = append(order, x.file)
		}
		pair[map[string]int{"keyfile": 0, "certfile": 1}[x.name]] = x
		byFile[x.file] = pair
	}
	for _, file := range order {
		key, cert := byFile[file][0], byFile[file][1]
		if len(cert.values) == 0 || cert.values[0] == "" {
			cert, key = key, setting{}
		}
		u := Use{Config: file, Line: cert.line, Port: lastPort(s.setting("port"))}
		if len(cert.values) > 0 {
			u.Cert, _ = s.location(cert.values[0], file)
		}
		if len(key.values) > 0 {
			name, ok := s.location(key.values[0], file)
			u.Key, u.KeyUnknown = name, !ok
		}
		if u.Cert != "" {
			s.finish(u)
		}
	}
}

// jenkinsStore reads the documented environment settings of the package's
// unit. The password setting next to them is never looked at.
func jenkinsStore(s *scan) {
	for _, pattern := range []string{"/etc/systemd/system/jenkins.service.d/*.conf", "/etc/default/jenkins", "/etc/sysconfig/jenkins"} {
		matches, _, err := s.files.glob(s.ctx, pattern)
		if err != nil {
			continue
		}
		for _, file := range matches {
			data, _, err := s.files.read(file, maxConfigBytes)
			if err != nil {
				s.failed(err)
				continue
			}
			for number, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || line[0] == '#' || line[0] == ';' {
					continue
				}
				if name, value, ok := strings.Cut(line, "="); ok && strings.TrimSpace(name) == "Environment" {
					line = value
				}
				if !strings.Contains(line, "JENKINS_HTTPS_KEYSTORE=") {
					continue
				}
				// One line can set several variables, also the password.
				words, ok := splitWords(line)
				if !ok {
					s.note(ReasonSyntax)
					continue
				}
				for _, w := range words {
					value, ok := strings.CutPrefix(w, "JENKINS_HTTPS_KEYSTORE=")
					if !ok {
						continue
					}
					if strings.ContainsAny(value, ";&|=") {
						s.note(ReasonSyntax) // more than a path
						continue
					}
					if name, ok := s.location(value, file); ok {
						s.finish(Use{Config: file, Line: number + 1, Cert: name})
					}
				}
			}
			clear(data)
		}
	}
}

// wildflyStores resolves the relative-to names that WildFly defines itself.
func wildflyStores(s *scan) {
	byGroup := map[int]map[string]setting{}
	var order []int
	for _, x := range s.doc.settings {
		if name := s.doc.groups[x.group].name; name != "file" && name != "keystore" {
			continue
		}
		if byGroup[x.group] == nil {
			byGroup[x.group] = map[string]setting{}
			order = append(order, x.group)
		}
		byGroup[x.group][x.name] = x
	}
	for _, g := range order {
		at, ok := byGroup[g]["path"]
		parent := s.doc.groups[s.doc.groups[g].parent].name
		if !ok || s.doc.groups[g].name == "file" && parent != "key-store" {
			continue
		}
		name, dir := at.values[0], ""
		if relative, ok := byGroup[g]["relative-to"]; ok && !path.IsAbs(name) {
			if relative.values[0] != "jboss.server.config.dir" {
				s.note(ReasonVariable)
				continue
			}
			dir = s.base
		}
		if name, ok := s.file(name, func() string { return dir }); ok {
			s.finish(Use{Config: at.file, Line: at.line, Cert: name})
		}
	}
}
