// Package linuxsteps writes the steps a root administrator follows when a
// service on a Linux host has to change before VERNIMP can deliver to it. It
// fills in the paths, owners and lines the agent reported.
//
// The steps are text for a person. Nothing here runs a command or authorizes
// one, and no command contains a password.
package linuxsteps

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// Plan is the preparation for one certificate of one service.
type Plan struct {
	Service     string     `json:"service"`
	Label       string     `json:"label"`
	Unit        string     `json:"unit,omitempty"`
	Containers  string     `json:"containers,omitempty"` // in place of a unit
	Certificate string     `json:"certificate"`
	Key         string     `json:"key,omitempty"`
	Chain       string     `json:"chain,omitempty"`
	Convert     bool       `json:"convert,omitempty"` // a JKS keystore becomes PKCS#12
	Directory   string     `json:"directory,omitempty"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
	// Unavailable says why the steps cannot be filled in. Steps is then empty.
	Unavailable string `json:"unavailable,omitempty"`
	Steps       []Step `json:"steps"`
}

// Step is one numbered step. Text says what it changes.
type Step struct {
	Title    string    `json:"title"`
	Text     string    `json:"text"`
	Lines    []Line    `json:"lines,omitempty"`
	Commands []Command `json:"commands,omitempty"`
	Undo     *Undo     `json:"undo,omitempty"` // absent if the step changes nothing
}

type Command struct {
	Text    string `json:"text,omitempty"`
	Command string `json:"command"`
}

type Undo struct {
	Text     string   `json:"text"`
	Commands []string `json:"commands,omitempty"`
}

// Line is one change in a configuration file.
type Line struct {
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"` // 0 if only the file is known
	Current string `json:"current"`        // the path to replace
	New     string `json:"new"`
	Written string `json:"written,omitempty"` // the whole setting, where its spelling is certain
}

const (
	liveDir      = "/etc/letsencrypt/live/"
	renewalDir   = "/etc/letsencrypt/renewal/"
	postfixID    = "postfix"
	openldapID   = "openldap"
	gitlabID     = "gitlab"
	gitlabFile   = "/etc/gitlab/gitlab.rb"
	strongswanID = "strongswan"
)

// moves are the blockers that go away when the files are in a directory of
// their own.
func moves(u workerchan.LinuxServiceUse) bool {
	return slices.ContainsFunc(u.Blockers, func(b string) bool {
		switch b {
		case "symbolic_link", "acme_client", "shared_directory", "directory_access", "path_characters", "file_extension", "java_keystore":
			return true
		}
		return false
	})
}

type file struct {
	from, to string
	uid, gid int
	mode     string
}

// job is one set of files of one service with every place that names it.
type job struct {
	service *linuxservices.Service
	found   workerchan.LinuxService
	use     workerchan.LinuxServiceUse
	places  []workerchan.LinuxServiceUse
	files   []file // certificate or keystore first
	open    bool   // everybody on the computer can read the current key
	refused string
}

// Build returns a plan for each certificate that has to move or needs a
// conversion. The report comes from the agent, so every value is checked again.
// scope is the host's latest reported Linux scope (nil if unknown); directories
// and units already covered by it never receive an overwriting allow command.
func Build(inventory workerchan.InventoryResult, scope *linuxbinding.HostScope) []Plan {
	plans := []Plan{}
	report := inventory.LinuxServices
	if !report.Valid() || report == nil {
		return plans
	}
	for _, s := range report.Services {
		jobs := jobsOf(s)
		uids, gids := owners(s, jobs)
		for _, j := range jobs {
			p := Plan{Service: s.ID, Label: s.Label, Unit: j.found.Unit, Certificate: j.use.Certificate, Key: j.use.Key, Chain: j.use.Chain,
				Convert: j.use.Layout == linuxservices.LayoutJKS, Steps: []Step{}}
			for _, c := range inventory.Certificates {
				if j.use.Fingerprint != "" && c.Fingerprint == j.use.Fingerprint && !c.NotAfter.IsZero() {
					expires := c.NotAfter
					p.NotAfter = &expires
				}
			}
			if p.Unavailable = j.refused; p.Unavailable == "" {
				p.Directory = directory(s.ID)
				if s.ID == harborID {
					p.Unit, p.Steps = "", j.harbor(report, scope, uids, gids)
					if len(j.files) == 0 {
						p.Directory = ""
					}
					plans = append(plans, p)
					continue
				}
				if j.service.Delivery.Container {
					p.Unit = ""
					p.Containers = shownContainers(j.containers())
				}
				p.Steps = j.steps(report, scope, uids, gids)
			}
			plans = append(plans, p)
		}
	}
	return plans
}

func directory(id string) string { return "/etc/" + id + "-tls" }

func jobsOf(s workerchan.LinuxService) []*job {
	var jobs []*job
	for _, u := range s.Uses {
		if !moves(u) && s.ID != harborID || u.Certificate == "" {
			continue
		}
		switch { // as the agent reports it
		case u.Layout == linuxservices.LayoutCombined && u.Key == u.Certificate:
			u.Key, u.KeyFile = "", nil
		case u.Layout == linuxservices.LayoutCombined && u.Key != "":
			u.Layout = linuxservices.LayoutPEM
		}
		i := slices.IndexFunc(jobs, func(j *job) bool {
			return j.use.Certificate == u.Certificate && j.use.Key == u.Key && j.use.Chain == u.Chain && (u.Container != "" || j.use.Unit == u.Unit)
		})
		if i < 0 {
			found := s
			if u.Container == "" && u.Unit != "" {
				found.Unit = u.Unit // each configuration file has its own
			} else if u.Container == "" && slices.Contains(u.Blockers, "unit_missing") {
				found.Unit = "" // the unit of the service belongs to another file
			}
			jobs = append(jobs, &job{service: linuxservices.Lookup(s.ID), found: found, use: u})
			i = len(jobs) - 1
		}
		if !slices.ContainsFunc(jobs[i].places, func(p workerchan.LinuxServiceUse) bool { return p.Config == u.Config && p.Line == u.Line }) {
			jobs[i].places = append(jobs[i].places, u)
		}
	}
	taken := map[string]bool{}
	for _, u := range s.Uses {
		for _, name := range []string{u.Certificate, u.Key, u.Chain} {
			taken[name] = true
		}
	}
	// The names do not depend on the order of the report.
	named := slices.Clone(jobs)
	slices.SortFunc(named, func(a, b *job) int {
		return strings.Compare(a.use.Certificate+"\n"+a.use.Key+"\n"+a.use.Chain+"\n"+a.use.Unit, b.use.Certificate+"\n"+b.use.Key+"\n"+b.use.Chain+"\n"+b.use.Unit)
	})
	for _, j := range named {
		if j.refused = j.refusal(); j.refused == "" {
			j.setFiles(taken)
		}
	}
	return jobs
}

// refusal says why the steps cannot be filled in for this host.
func (j *job) refusal() string {
	s, u := j.service, j.use
	private := u.KeyFile
	if u.Layout != linuxservices.LayoutPEM {
		private = u.CertFile
	}
	if s != nil && s.ID == harborID {
		return j.harborRefusal()
	}
	switch {
	case s == nil || s.Refusal("") != "" || s.Delivery.Container != (u.Container != ""):
		return "The agent does not deliver to this service."
	case s.ID == strongswanID:
		return "strongSwan reads private keys only from its own directories, so these steps cannot move the files. If the path contains a symbolic link, replace it with a copy of the file, then inspect the computer again."
	case s.Delivery.Container && len(j.containers()) != len(j.places):
		return "The name of a container does not fit a grant, so the agent cannot restart it."
	case s.Delivery.Container && j.keystore():
		return "The steps for a container cover PEM files only."
	case !s.Delivery.Container && j.found.Unit == "":
		return "No single systemd unit was found for this service. Load the unit, then inspect the computer again."
	case !s.Delivery.Container && (!s.Matches(j.found.Unit) || s.Refusal(j.found.Unit) != ""):
		return "The agent has no verified test and activation for this unit."
	case u.Config == "" && !s.OnCommandLine():
		return "The service uses its standard location, and no configuration line names it. If the service has a setting for the path, set it, then inspect the computer again."
	case slices.Contains(u.Blockers, "key_unknown") || u.Layout == linuxservices.LayoutPEM && u.Key == "":
		return "The configuration does not name a private key file, so the steps are not known."
	case u.Layout == linuxservices.LayoutPEM && (u.Key == u.Certificate || u.Key == u.Chain):
		return "The configuration names one file for the private key and for a certificate, so the steps are not known."
	case s.ID == postfixID && u.Layout != linuxservices.LayoutPEM || slices.Contains(u.Blockers, "key_order"):
		return "This service needs the certificate and the key in separate files. Set them up that way, then inspect the computer again."
	case !slices.Contains([]string{linuxservices.LayoutPEM, linuxservices.LayoutCombined, linuxservices.LayoutPKCS12, linuxservices.LayoutJKS}, u.Layout):
		return "The format of the file is not known, so the steps are not known."
	case j.keystore() && s.ID == openldapID:
		return "OpenLDAP reads PEM files, and this file is a keystore. Set up PEM files, then inspect the computer again."
	case j.keystore() && u.Key != "":
		return "The configuration names a keystore and a separate private key. Remove the setting that the service does not use, then inspect the computer again."
	case u.Layout != linuxservices.LayoutPEM && u.Chain != "" && u.Chain != u.Certificate:
		return "The configuration names a separate file for the chain, but a delivery writes the chain into the file with the key. Remove the setting for the chain, then inspect the computer again."
	case j.openldap() && u.Chain != "":
		return "The steps for cn=config cover the certificate and the key only, and this service also names a file for the chain. Put the chain into the certificate file and remove its setting, then inspect the computer again."
	case s.ID == gitlabID && (j.keystore() || u.Chain != ""):
		return "GitLab reads one PEM file with the certificate and its chain, and one with the key. Set them up that way, then inspect the computer again."
	case s.ID == gitlabID && slices.ContainsFunc(j.places, func(p workerchan.LinuxServiceUse) bool { return gitlabSetting(p.Config) == "" }):
		return "A configuration file that GitLab does not generate names this certificate. Change the path there or in gitlab.rb, then inspect the computer again."
	case private == nil:
		return "The agent could not read the owner and mode of the current files. Check that they exist, then inspect the computer again."
	}
	return ""
}

func (j *job) setFiles(taken map[string]bool) {
	u := j.use
	extension := ".pem"
	private := u.KeyFile
	if u.Layout == linuxservices.LayoutPKCS12 || u.Layout == linuxservices.LayoutJKS {
		extension = ".p12"
	}
	if u.Layout != linuxservices.LayoutPEM {
		private = u.CertFile
	}
	if j.found.ID == harborID && !moves(u) {
		return // the files stay where they are
	}
	var to func(string) string
	base := stem(u.Certificate)
	for n := 1; ; n++ {
		name := base
		if n > 1 {
			name += "-" + strconv.Itoa(n)
		}
		to = func(end string) string { return directory(j.found.ID) + "/" + name + end }
		if !taken[to(extension)] && !taken[to(".key")] && !taken[to(extension+".key")] && !taken[to(".chain.pem")] {
			break
		}
	}
	// A key keeps the account that reads it today, but never more than its
	// group. The certificate is public and belongs to root.
	uid, gid, mode := private.UID, 0, "0600"
	bits, _ := strconv.ParseUint(private.Mode, 8, 32) // the report has checked it
	j.open = bits&0004 != 0
	if bits&0040 != 0 && private.GID != 0 {
		gid, mode = private.GID, "0640"
	}
	if u.Layout == linuxservices.LayoutPEM {
		key := file{from: u.Key, to: to(".key"), uid: uid, gid: gid, mode: mode}
		if j.implied() {
			key.to = to(extension) + ".key"
		}
		j.files = append(j.files, file{u.Certificate, to(extension), 0, 0, "0644"}, key)
		if u.Chain != "" && u.Chain != u.Certificate {
			j.files = append(j.files, file{u.Chain, to(".chain.pem"), 0, 0, "0644"})
		}
	} else {
		j.files = append(j.files, file{u.Certificate, to(extension), uid, gid, mode})
	}
	for _, f := range j.files {
		taken[f.to] = true
	}
}

// implied reports whether HAProxy finds the key by the name of the
// certificate, so that no setting has to name it.
func (j *job) implied() bool {
	return j.found.ID == "haproxy" && j.use.Key == j.use.Certificate+".key"
}

func (j *job) keystore() bool {
	return j.use.Layout == linuxservices.LayoutJKS || j.use.Layout == linuxservices.LayoutPKCS12
}

// stem is the readable part of a new file name.
func stem(name string) string {
	base := path.Base(name)
	if rest, ok := strings.CutPrefix(name, liveDir); ok && strings.Contains(rest, "/") {
		base, _, _ = strings.Cut(rest, "/")
	} else if ext := path.Ext(base); len(ext) < len(base) {
		base = strings.TrimSuffix(base, ext)
	}
	base = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, base)
	if base = strings.Trim(base[:min(len(base), 64)], ".-"); base == "" {
		return "certificate"
	}
	return base
}

// owners collects every account that owns a file in the new directory, because
// a grant replaces the earlier one for the same directory.
func owners(s workerchan.LinuxService, jobs []*job) (uids, gids []int) {
	uids, gids = []int{0}, []int{0}
	dir := directory(s.ID)
	for _, u := range s.Uses {
		for name, f := range map[string]*workerchan.LinuxFileOwner{u.Certificate: u.CertFile, u.Key: u.KeyFile} {
			if name != "" && f != nil && path.Dir(name) == dir {
				uids, gids = append(uids, f.UID), append(gids, f.GID)
			}
		}
	}
	for _, j := range jobs {
		for _, f := range j.files {
			uids, gids = append(uids, f.uid), append(gids, f.gid)
		}
	}
	slices.Sort(uids)
	slices.Sort(gids)
	return slices.Compact(uids), slices.Compact(gids)
}

var plainWord = regexp.MustCompile(`^[a-zA-Z0-9_./:@,=-]+$`)

// quote makes one argument for a POSIX shell. Reported paths are printable
// ASCII, so nothing can end the line.
func quote(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sudo(args ...string) string {
	out := "sudo"
	for _, a := range args {
		out += " " + quote(a)
	}
	return out
}

func idList(ids []int) string {
	text := make([]string, len(ids))
	for i, id := range ids {
		text[i] = strconv.Itoa(id)
	}
	return strings.Join(text, ",")
}

func plainList(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	default:
		return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
	}
}

func isAre(items []string) string {
	if len(items) > 1 {
		return "are"
	}
	return "is"
}

func ownerSummary(uids, gids []int) string {
	u := slices.Clone(uids)
	g := slices.Clone(gids)
	slices.Sort(u)
	slices.Sort(g)
	return "UID " + strings.ReplaceAll(idList(slices.Compact(u)), ",", ", ") + "; GID " + strings.ReplaceAll(idList(slices.Compact(g)), ",", ", ")
}

func (f file) install(from string) string {
	copyFile := sudo("install", "-o", strconv.Itoa(f.uid), "-g", strconv.Itoa(f.gid), "-m", f.mode, "--", from, f.to)
	return sudo("test", "!", "-e", f.to) + " && " + copyFile
}

func (j *job) steps(report *workerchan.LinuxServices, scope *linuxbinding.HostScope, uids, gids []int) []Step {
	dir := directory(j.found.ID)
	steps := []Step{{
		Title:    "Create a directory for the certificate files",
		Text:     "The agent writes only into directories that belong to root. This one is for the certificates of this service, which does not use it yet.",
		Commands: []Command{{Command: sudo("install", "-d", "-o", "root", "-g", "root", "-m", "0755", "--", dir)}},
		Undo:     &Undo{Text: "Remove the directory. The command refuses if it still holds files.", Commands: []string{sudo("rmdir", "--", dir)}},
	}}
	if j.use.Layout == linuxservices.LayoutJKS {
		steps = append(steps, j.convert()...)
	} else {
		steps = append(steps, j.copy())
	}
	grant := j.grantStep(dir, scope, uids, gids)
	if j.service.Delivery.Container {
		steps = append(steps, j.mount(), j.recreate(), grant)
	} else {
		steps = append(steps, j.configure(), j.activate(), grant)
	}
	password := ""
	if j.keystore() {
		password = "On the page of this computer, choose Store PKCS#12 password… and enter the password of the keystore. The place needs it. "
	}
	steps = append(steps, Step{Title: "Set up the delivery in VERNIMP", Text: password + "Choose Inspect now. The service then appears with the new path. Choose Manage with VERNIMP, set up the place and deliver. " +
		"Do this soon: until the first delivery, nothing renews the files in the new directory."})
	return append(steps, j.retire(report))
}

func (j *job) openNote() string {
	if !j.open {
		return ""
	}
	return " Every account on the computer can read the current file with the key, and the copy ends that. If the service then cannot read it, give the copy the group of the service and mode 0640, and add the number of that group to --gids in the vernimp-agent command below."
}

func (j *job) copy() Step {
	step := Step{Title: "Copy the current files",
		Text: "The copies hold the contents, not links. The key keeps the account that can read it today. The current files stay as they are." + j.openNote() +
			" If a file with the new name exists, the command does nothing."}
	remove := []string{"rm", "--"}
	for _, f := range j.files {
		step.Commands = append(step.Commands, Command{Command: f.install(f.from)})
		remove = append(remove, f.to)
	}
	step.Undo = &Undo{Text: "Delete the copies. Do this only while the service still uses the previous files.", Commands: []string{sudo(remove...)}}
	return step
}

func (j *job) convert() []Step {
	f := j.files[0]
	draft := "/root/vernimp-" + path.Base(f.to)
	return []Step{{
		Title:    "Check what the keystore contains",
		Text:     "This changes nothing. keytool asks for the password of the keystore. The list must show exactly one PrivateKeyEntry. If keytool is not found, use the one in the bin directory of the Java that runs the service.",
		Commands: []Command{{Command: sudo("keytool", "-list", "-keystore", f.from)}},
	}, {
		Title: "Convert the keystore to PKCS#12",
		Text: "This writes a new file that only root can reach. The JKS keystore stays as it is. keytool asks for the passwords, so none of them is in the command. For the new keystore, enter the password that the key has now. " +
			"A PKCS#12 keystore has one password for the store and the key. If the list showed more entries, add -srcalias and the alias of the server key.",
		Commands: []Command{
			{Command: sudo("keytool", "-importkeystore", "-srckeystore", f.from, "-destkeystore", draft, "-deststoretype", "PKCS12")},
			{Text: "Check the result. It must show one PrivateKeyEntry.", Command: sudo("keytool", "-list", "-storetype", "PKCS12", "-keystore", draft)},
		},
		Undo: &Undo{Text: "Delete the converted file.", Commands: []string{sudo("rm", "--", draft)}},
	}, {
		Title: "Put the new keystore in place",
		Text: "The file gets the account that can read the keystore today." + j.openNote() +
			" The command then deletes the converted file in /root. If a file with the new name exists, it does nothing.",
		Commands: []Command{{Command: f.install(draft) + " && " + sudo("rm", "--", draft)}},
		Undo:     &Undo{Text: "Delete the copy. Do this only while the service still uses the JKS keystore.", Commands: []string{sudo("rm", "--", f.to)}},
	}}
}

// openldap reports whether the service keeps its settings in the cn=config
// database, whose files must not be edited. slapd prefers it to slapd.conf.
func (j *job) openldap() bool {
	return j.found.ID == openldapID && slices.ContainsFunc(j.places, func(u workerchan.LinuxServiceUse) bool { return strings.HasSuffix(u.Config, ".ldif") })
}

func ldapModify(cert, key string) string {
	return "sudo ldapmodify -Y EXTERNAL -H ldapi:/// <<'EOF'\ndn: cn=config\nchangetype: modify\nreplace: olcTLSCertificateFile\nolcTLSCertificateFile: " + cert +
		"\n-\nreplace: olcTLSCertificateKeyFile\nolcTLSCertificateKeyFile: " + key + "\nEOF"
}

// loads names what a delivery reloads or restarts.
func (j *job) loads() string {
	if j.service.Delivery.Container {
		return shownContainers(j.containers())
	}
	if j.service.Delivery.Loads != "" {
		return j.service.Delivery.Loads
	}
	return j.found.Unit
}

// does says in words what the agent may do to activate a delivery.
func (j *job) does() string {
	if j.service.Delivery.Local != "" {
		return "load new files into " + j.found.Unit + " while it runs"
	}
	return j.service.Delivery.Action + " " + j.loads()
}

// gitlabSetting is the prefix in gitlab.rb for the part of GitLab whose nginx
// file this is, or "" for a file that GitLab does not generate.
func gitlabSetting(config string) string {
	name, ok := strings.CutSuffix(path.Base(config), ".conf")
	if dir := path.Dir(config); !ok || dir != "/var/opt/gitlab/nginx/conf" && dir != "/var/opt/gitlab/nginx/conf/service_conf" {
		return ""
	}
	switch strings.TrimSuffix(strings.TrimPrefix(name, "gitlab-"), "-http") {
	case "http", "rails", "smartcard":
		return "nginx"
	case "registry":
		return "registry_nginx"
	case "pages":
		return "pages_nginx"
	case "mattermost":
		return "mattermost_nginx"
	case "kas":
		return "gitlab_kas_nginx"
	}
	return ""
}

// gitlabLines changes gitlab.rb. GitLab writes its nginx files from it, so a
// change in the reported file would be lost.
func (j *job) gitlabLines() (lines []Line) {
	for _, place := range j.places {
		for i, name := range []string{"ssl_certificate", "ssl_certificate_key"} {
			f := j.files[min(i, len(j.files)-1)]
			line := Line{File: gitlabFile, Current: f.from, New: f.to, Written: gitlabSetting(place.Config) + "['" + name + "'] = \"" + f.to + "\""}
			if !slices.Contains(lines, line) {
				lines = append(lines, line)
			}
		}
	}
	return lines
}

// keyNote explains a key that the table of changes does not list.
func (j *job) keyNote() string {
	switch {
	case j.implied():
		return " HAProxy finds the key by its name, which is the name of the certificate file with .key at the end. If a setting names the key, change it too."
	case j.use.Layout == linuxservices.LayoutCombined && !j.openldap() && j.found.ID != gitlabID:
		return " The file holds the certificate and the key. If a second setting names it for the key, change that too."
	}
	return ""
}

func (j *job) configure() (step Step) {
	store := ""
	if j.use.Layout == linuxservices.LayoutJKS {
		store = j.service.StoreType
		if store == "" {
			store = "If the service has a setting for the type of the keystore, set it to PKCS12."
		}
		store = " " + store + " If the password of the new keystore differs from the old one, change it in the service as well."
	}
	step = Step{Title: "Change the service configuration"}
	for _, place := range j.places {
		for role, name := range []string{j.use.Certificate, j.use.Key, j.use.Chain} {
			i := slices.IndexFunc(j.files, func(f file) bool { return f.from == name })
			if i < 0 || role == 1 && j.implied() {
				continue
			}
			f := j.files[i]
			line := Line{File: place.Config, Current: f.from, New: f.to, Written: j.service.SettingLine(role, f.to)}
			if role == 0 {
				line.Line = place.Line // the report has the line of the certificate only
			}
			if !slices.Contains(step.Lines, line) {
				step.Lines = append(step.Lines, line)
			}
		}
	}
	unit := j.found.Unit
	defer func() { step.Text += j.keyNote() }()
	switch {
	case j.openldap():
		// slapd needs both settings, also if one file holds the certificate and
		// the key.
		cert, key := j.files[0], j.files[len(j.files)-1]
		step.Text = "OpenLDAP keeps this setting in its cn=config database, so the file must not be edited. The command changes both paths at once, and slapd reads the new files immediately."
		if len(j.files) == 1 {
			step.Text += " One file holds the certificate and the key, so both settings name it."
		}
		if slices.ContainsFunc(j.places, func(u workerchan.LinuxServiceUse) bool { return !strings.HasSuffix(u.Config, ".ldif") }) {
			step.Text += " slapd.conf names the same files, but slapd does not read it while cn=config exists."
		}
		step.Lines = nil
		step.Commands = []Command{{Command: ldapModify(cert.to, key.to)}}
		step.Undo = &Undo{Text: "Set the previous paths again.", Commands: []string{ldapModify(cert.from, key.from)}}
	case j.found.ID == gitlabID:
		saved := savedCopy(gitlabFile)
		step.Text = "GitLab writes its nginx files from " + gitlabFile + ", so the change belongs there. First save a copy. Then open the file as root and set the paths in the table. A line can be missing or a comment, because GitLab has a default for it. Add it in that case. " +
			"Newer versions of GitLab write these settings as gitlab_rails['nginx'][…], registry['nginx'][…], gitlab_pages['nginx'][…] and gitlab_kas['nginx'][…]. Use the form that your file already has. " +
			"If GitLab renews this certificate through its own Let's Encrypt integration, also set letsencrypt['enable'] = false. GitLab does not change until the next step."
		step.Lines = j.gitlabLines()
		step.Commands = []Command{{Text: "Save " + gitlabFile + ".", Command: sudo("test", "!", "-e", saved) + " && " + sudo("cp", "-p", "--", gitlabFile, saved)},
			{Text: "Show the settings that the file has today.", Command: sudo("grep", "-nH", "-e", "ssl_certificate", "-e", "letsencrypt", "--", gitlabFile)}}
		step.Undo = &Undo{Text: "Put the previous values back. If nothing else in the file has changed since, you can restore the saved copy instead.", Commands: []string{sudo("cp", "--", saved, gitlabFile)}}
	case j.use.Config == "":
		step.Text = "The path is on the command line of " + unit + ", or in a file with variables that the unit loads. Replace it there. If you change the unit, use systemctl edit, so that the file of the package stays as it is." + store
		step.Commands = []Command{{Text: "Show the unit and its files.", Command: sudo("systemctl", "cat", "--", unit)}, {Text: "Change the unit.", Command: sudo("systemctl", "edit", "--", unit)}}
		step.Undo = &Undo{Text: "Put the previous values back in the same place."}
	default:
		var files []string
		for _, place := range j.places {
			if !slices.Contains(files, place.Config) {
				files = append(files, place.Config)
			}
		}
		step.Text = "The agent never edits this configuration. First save a copy, outside the directory of the service so that the service does not load it. Then open the file as root and make the changes in the table. The running service does not change until the next step." + store
		if j.found.ID == "exim" && strings.HasSuffix(j.use.Config, "/config.autogenerated") {
			step.Text = "Debian generates this file, so a change in it is lost. Set MAIN_TLS_CERTIFICATE and MAIN_TLS_PRIVATEKEY to the new paths in /etc/exim4/exim4.conf.localmacros, or change the file below /etc/exim4 that sets them. Then run sudo update-exim4.conf."
			step.Undo = &Undo{Text: "Put the previous paths back and run sudo update-exim4.conf again."}
			break
		}
		undo := Undo{Text: "Put the previous values back. If nothing else in the file has changed since, you can restore the saved copy instead."}
		search := []string{"grep", "-nHF"}
		for _, f := range j.files {
			search = append(search, "-e", f.from)
		}
		for _, name := range files {
			saved := savedCopy(name)
			step.Commands = append(step.Commands, Command{Text: "Save " + name + ".", Command: sudo("test", "!", "-e", saved) + " && " + sudo("cp", "-p", "--", name, saved)})
			undo.Commands = append(undo.Commands, sudo("cp", "--", saved, name))
		}
		step.Commands = append(step.Commands, Command{Text: "Show every line with a path to replace. If a line is missing here, the configuration uses a relative path, a variable or a directory for it, or sets it in another file.",
			Command: sudo(append(append(search, "--"), files...)...)})
		step.Undo = &undo
	}
	return step
}

// savedCopy names the backup of a configuration file. A service can load every
// file in its own directories, so the copy goes elsewhere.
func savedCopy(name string) string {
	flat := strings.ReplaceAll(strings.TrimPrefix(name, "/"), "/", "_")
	return "/root/before-vernimp_" + flat[max(0, len(flat)-200):]
}

// restartDatabase is the one restart that a move of the files needs. Later
// deliveries replace the files in place and need none. A server can run without
// TLS after it, so "active" and the paths prove nothing: a client must connect
// with TLS and see the certificate of the new file.
func (j *job) restartDatabase() Step {
	unit, client := j.found.Unit, "mysql"
	tls := "--ssl-mode=REQUIRED"
	if unit == "mariadb.service" {
		client, tls = "mariadb", "--ssl"
	}
	ask := func(options string) string {
		return sudo(client) + " " + options + " " + tls + " -e " +
			quote("SELECT @@GLOBAL.ssl_cert, @@GLOBAL.ssl_key, @@GLOBAL.socket; SHOW SESSION STATUS LIKE 'Ssl_cipher'")
	}
	const leaf = "openssl x509 -noout -fingerprint -sha256"
	restart := sudo("systemctl", "restart", "--", unit)
	return Step{Title: "Restart the server at a planned time",
		Text: "The server reads the new paths when it starts. The restart ends all connections, and the databases are not available until the server runs again. Clients then see the same certificate as before. Later deliveries load their files without a restart. Continue with the next step only if every check below succeeds. Otherwise undo this step.",
		Commands: []Command{{Text: "First make sure that the server may read " + directory(j.found.ID) + ". AppArmor on Ubuntu and SELinux on Red Hat Enterprise Linux allow only some directories. Without a rule for this one, the server can fail to start, or start without TLS. Then restart it.", Command: restart},
			{Text: "Check that it runs. This does not show yet whether TLS works.", Command: sudo("systemctl", "is-active", "--", unit)},
			{Text: "Sign in as a database administrator with TLS. Use this command if the database account root signs in through the socket, which is the default on Debian and Ubuntu and for MariaDB. If the server uses a socket of its own, add --socket=PATH. The result must name the new files, and Ssl_cipher must have a value. If the result names the previous files, another setting takes precedence, for example one from SET PERSIST.",
				Command: ask("--protocol=socket -u root")},
			{Text: "Use this one instead if root has a password.", Command: ask("--protocol=socket -u root -p")},
			{Text: "Show the certificate that the server presents. If the server uses another socket, put its path from the check above into the command.",
				Command: "sudo openssl s_client -starttls mysql -unix /run/mysqld/mysqld.sock </dev/null 2>/dev/null | " + leaf},
			{Text: "Show the certificate in the new file. Both fingerprints must be the same.", Command: "sudo " + leaf + " -in " + quote(j.files[0].to)}},
		Undo: &Undo{Text: "Undo the change in the configuration, then restart the server again. This interrupts it a second time. Check with the commands above that it presents its certificate from the previous files.", Commands: []string{restart}}}
}

func (j *job) activate() Step {
	if j.service.Delivery.Local != "" {
		return j.restartDatabase()
	}
	unit, action := j.found.Unit, j.service.Delivery.Action
	step := Step{Title: "Test and " + action + " the service", Undo: &Undo{Text: "Undo the change in the configuration, then run the commands of this step again."}}
	tests := j.service.TestCommands()
	if len(tests) > 1 {
		if named := slices.IndexFunc(tests, func(t []string) bool { return slices.Contains(t, j.use.Config) }); named >= 0 {
			tests = tests[named : named+1]
		}
	}
	for i, t := range tests {
		text := "Test the configuration."
		if i > 0 {
			text = "Use this test if the program above is not installed."
		}
		step.Commands = append(step.Commands, Command{Text: text, Command: sudo(t...)})
	}
	if j.found.ID == gitlabID {
		step.Title = "Apply the change and reload the nginx of GitLab"
		step.Text = "The first command applies every change in gitlab.rb since the last time, not only this one, and can restart parts of GitLab. Run it when that is acceptable. Clients see the same certificate as before. Continue only if each command succeeds."
		step.Commands = append([]Command{{Text: "Apply gitlab.rb.", Command: sudo("gitlab-ctl", "reconfigure")}}, step.Commands...)
		step.Commands = append(step.Commands, Command{Text: "Load the new files.", Command: sudo(j.service.Delivery.Activate...)},
			Command{Text: "Check that nginx runs.", Command: sudo("gitlab-ctl", "status", "nginx")})
		return step
	}
	run := Command{Text: "Load the new configuration.", Command: sudo("systemctl", action, "--", unit)}
	if action == "restart" {
		step.Text = "The restart interrupts the connections of " + unit + "."
	} else {
		step.Text = "The reload keeps " + unit + " running."
	}
	step.Text += " Clients see the same certificate as before."
	if len(tests) > 0 {
		step.Text += " Continue only if the test passes."
	} else {
		step.Text += " This service has no test, so a mistake shows only now."
	}
	step.Text += " If the service cannot read the new files, check journalctl -k for a refusal by AppArmor or SELinux."
	step.Commands = append(step.Commands, run, Command{Text: "Check that it runs.", Command: sudo("systemctl", "is-active", "--", unit)})
	return step
}

// replaces warns about the one command that can take a permission away.
const replaces = "A new allow command replaces the whole entry, so repeat every option that you want to keep. The agent asks for --replace first, but an older agent replaces the entry at once."

func (j *job) grantStep(dir string, scope *linuxbinding.HostScope, uids, gids []int) Step {
	var commands []Command
	var undo []string
	var held []string
	need := ""
	grantedDir, grantedUnit := false, false
	if scope != nil && scope.CoversDirectory(dir) {
		held = append(held, dir)
	} else {
		allow := []string{"vernimp-agent", "allow", "--path", dir}
		if u, g := idList(uids), idList(gids); u != "0" || g != "0" {
			allow = append(allow, "--uids", u, "--gids", g)
		}
		commands = append(commands, Command{Command: sudo(allow...)})
		undo = append(undo, sudo("vernimp-agent", "allow", "--remove", "--path", dir))
		grantedDir = true
	}
	if j.service.Delivery.Container {
		// Recreating a container can end an earlier grant, so it is given again,
		// unless a Quadlet unit already has a conflicting non-container grant.
		for _, c := range j.containers() {
			had := scope != nil && slices.Contains(scope.Units, c.unit)
			if c.definition != "" && had && !c.changed {
				held = append(held, c.unit)
				continue
			}
			commands = append(commands, Command{Command: sudo(c.allow()...)})
			// What was allowed before may serve something else, so undoing this step keeps it.
			if !had {
				undo = append(undo, sudo(append(c.allow(), "--remove")...))
			}
			grantedUnit = true
		}
	} else {
		keystore := j.use.Layout == linuxservices.LayoutJKS
		if keystore || slices.Contains(j.use.Blockers, "unit_not_allowed") {
			if scope != nil && slices.Contains(scope.Units, j.found.Unit) {
				held = append(held, j.found.Unit)
				if keystore {
					need = " This service needs it with --profile " + linuxbinding.PFXUnit + "."
				}
			} else {
				text := ""
				unit := []string{"vernimp-agent", "allow", "--service", j.found.ID, "--unit", j.found.Unit}
				if keystore || j.use.Kind == linuxbinding.PFXUnit {
					unit = append(unit, "--profile", linuxbinding.PFXUnit)
				}
				if j.service.Delivery.Local != "" {
					text = "The agent signs in as vernimp without a password. If the account is missing, the command changes nothing and shows how to create it. A successful sign-in does not test the reload privilege."
				}
				if effect := j.service.Delivery.Confirm; effect != "" {
					unit = append(unit, "--action", j.service.Delivery.Action)
					text = "Every delivery then needs a " + j.service.Delivery.Action + ", which " + effect + ". Run this command only if that is acceptable."
				}
				commands = append(commands, Command{Text: text, Command: sudo(unit...)})
				undo = append(undo, sudo("vernimp-agent", "allow", "--remove", "--unit", j.found.Unit))
				grantedUnit = true
			}
		}
	}
	if len(commands) == 0 {
		return Step{
			Title:    "Check the existing permission",
			Text:     plainList(held) + " " + isAre(held) + " already allowed on this computer. Check with the command below that the existing permission covers these files (" + ownerSummary(uids, gids) + ") and this use." + need + " " + replaces,
			Commands: []Command{{Command: sudo("vernimp-agent", "status")}},
		}
	}
	text := "This gives the agent write access to the new directory. It does not start a delivery."
	if grantedDir && grantedUnit {
		text = "This gives the agent write access to the new directory and lets it " + j.does() + ". It does not start a delivery."
	} else if grantedUnit {
		text = "This lets the agent " + j.does() + ". It does not start a delivery."
	}
	if len(held) > 0 {
		text += " " + plainList(held) + " " + isAre(held) + " already allowed on this computer, so check the existing entry with sudo vernimp-agent status before changing it." + need + " " + replaces
		commands = append(commands, Command{Text: "Check the existing permission.", Command: sudo("vernimp-agent", "status")})
	}
	step := Step{Title: "Allow the agent to deliver here", Text: text, Commands: commands}
	if len(undo) > 0 {
		step.Undo = &Undo{Text: "Withdraw the permission. Keep it if another certificate of this service uses it.", Commands: undo}
		if grantedUnit && j.service.Delivery.Local == linuxservices.LocalMySQL {
			step.Undo.Text = "Finish the last delivery before withdrawing permission. Keep it if another certificate uses it. Removing permission or uninstalling the agent leaves database privileges in place. Ask the database administrator to remove vernimp@localhost only if created solely for this agent and no longer used. Leave root, shared accounts and plugins alone."
		}
	}
	return step
}

// lineage is the certbot certificate a file belongs to, or "".
func lineage(name string) string {
	rest, ok := strings.CutPrefix(name, liveDir)
	if line, _, more := strings.Cut(rest, "/"); ok && more {
		return line
	}
	return ""
}

// retireStep says when the previous files are no longer the way back. Without
// a live check only a person can tell.
func (j *job) retireStep() Step {
	if j.service.Delivery != nil && j.service.Delivery.Local != "" {
		return Step{Title: "After the first delivery, stop the previous renewal",
			Text: "Wait until the agent confirms that the database uses the new files and presents the new certificate. If the reload is unconfirmed, the new files stay in place and the agent checks again. Keep the previous renewal until delivery succeeds. Then stop it for this certificate."}
	}
	if j.service.Delivery.Unchecked() {
		return Step{Title: "After the first delivery, check the service and stop the previous renewal",
			Text: "VERNIMP cannot see which certificate this service uses. Connect a client after the first delivery and check the certificate there. Until then, the previous files and their renewal are the way back. If a script or another client renews the previous files, stop it for this certificate."}
	}
	return Step{Title: "After the first verified delivery, stop the previous renewal",
		Text: "Wait until the live check in VERNIMP has verified the first delivery. Until then, the previous files and their renewal are the way back. If a script or another client renews the previous files, stop it for this certificate."}
}

// retire ends the previous renewal. It comes last, because the previous client
// is the way back until a delivery is verified.
func (j *job) retire(report *workerchan.LinuxServices) Step {
	step := j.retireStep()
	name := lineage(j.use.Certificate)
	if name == "" {
		name = lineage(j.use.Key)
	}
	if name == "" {
		return step
	}
	var others []string
	for _, s := range report.Services {
		for _, u := range s.Uses {
			same := s.ID == j.found.ID && u.Certificate == j.use.Certificate && u.Key == j.use.Key && u.Chain == j.use.Chain
			if !same && !slices.Contains(others, s.Label) && (lineage(u.Certificate) == name || lineage(u.Key) == name || lineage(u.Chain) == name) {
				others = append(others, s.Label)
			}
		}
	}
	if len(others) > 0 {
		step.Text += fmt.Sprintf(" On this computer, %s still uses the certbot certificate %s. Move it first, and keep certbot running for it until then.", strings.Join(others, ", "), name)
		return step
	}
	active := renewalDir + name + ".conf"
	step.Text += " certbot renews every certificate with a .conf file in " + strings.TrimSuffix(renewalDir, "/") + ". The command renames that file, so certbot skips this certificate. It deletes nothing."
	step.Commands = []Command{{Command: sudo("mv", "-n", "--", active, active+".disabled")}}
	step.Undo = &Undo{Text: "Rename the file back. certbot then renews the certificate again.", Commands: []string{sudo("mv", "-n", "--", active+".disabled", active)}}
	return step
}
