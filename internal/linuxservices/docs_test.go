package linuxservices

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

const servicesDocument = "../../docs/agents/LINUX-SERVICES.md"

func documentRow(s Service) string {
	code := func(values []string) string {
		if len(values) == 0 {
			return ""
		}
		return "`" + strings.Join(values, "`, `") + "`"
	}
	sources := append([]string{}, s.Configs...)
	for _, f := range s.Fixed {
		name := f.Cert
		if !strings.HasPrefix(name, "/") {
			name = s.Dir + "/" + name
		}
		sources = append(sources, name)
	}
	read := code(sources)
	if s.Args {
		read = strings.TrimPrefix(read+", command line of the unit", ", ")
	}
	if read == "" && s.Dir != "" {
		read = code([]string{s.Dir})
	}
	if read == "" {
		read = "Definitions on the host"
	}
	action, test, check := map[string]string{
		BlockAdapter: "Reported only. Use its own connection type", BlockOwnCA: "Reported only. The service has its own CA",
		BlockNSS: "Reported only. The files are an NSS database", BlockContainer: "Reported only. Harbor needs its own script",
		BlockActivation: "Reported only. Needs its own command", BlockUnit: "Reported only. No verified test and activation",
	}[s.Blocker], "", ""
	if d := s.Delivery; d != nil {
		action = strings.ToUpper(d.Action[:1]) + d.Action[1:]
		var tests []string
		for _, line := range d.Tests {
			tests = append(tests, strings.Join(line, " "))
		}
		test = code(tests)
		if test == "" {
			test = "Unit is running"
		}
		if d.Container {
			action, test = "Restart of the one container that was allowed", "Container runs and mounts the files"
		}
		if len(d.Units) > 0 {
			action += ", only " + code(d.Units)
		}
		if len(d.Activate) > 0 {
			action += " of its nginx with `" + strings.Join(d.Activate, " ") + "`"
		}
		if d.Local == LocalMySQL {
			action += " with `ALTER INSTANCE RELOAD TLS` or `FLUSH SSL`"
			test = "Sign-in of root through the socket, release, TLS and the files in use"
		}
		if d.Unchecked() {
			action += ", never verified"
			if d.Confirm != "" {
				action += ". Must be named when it is allowed"
			}
		} else if d.Kind != "generic_unit" {
			action += " (`" + d.Kind + "`)"
			test = "Test of the profile"
		}
		switch {
		case d.Local != "":
			check = "None from the network. The agent checks on the local socket"
		case d.Unchecked():
			check = "None"
		case d.Port == 0:
			action, test, check = "Reported only. No live check", "", "None"
		case d.Probe == "":
			check = "TLS"
		default:
			check = map[string]string{"smtp_starttls": "SMTP STARTTLS", "postgresql_starttls": "PostgreSQL", "ftp_starttls": "FTP with TLS", "zabbix_tls": "Zabbix"}[d.Probe]
		}
		if d.Port != 0 {
			check += ", " + strconv.Itoa(d.Port)
		}
	}
	return "| " + strings.Join([]string{"[" + s.Label + "](" + s.Docs + ")", "`" + s.ID + "`", code(s.Units), read, action, test, check}, " | ") + " |"
}

// Every service without a delivery is explained: why, what the operator can do
// today and whether that changes.
func TestDocumentExplainsServicesWithoutDelivery(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(servicesDocument)
	if err != nil {
		t.Fatal(err)
	}
	why := map[string]string{BlockAdapter: "Has its own connection type", BlockOwnCA: "The service has its own CA", BlockNSS: "The certificate is in an NSS database",
		BlockContainer: "", BlockActivation: "Needs its own command", BlockUnit: "The unit ", BlockCheck: "No live check"}
	explained := map[string][]string{}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		cells := strings.Split(strings.Trim(line, "|"), " | ")
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| [") || len(cells) != 5 || !strings.HasPrefix(cells[1], "`") {
			continue
		}
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		explained[strings.Trim(cells[1], "`")] = cells
	}
	for _, s := range Catalogue() {
		cells, listed := explained[s.ID]
		delete(explained, s.ID)
		refusal := s.Refusal("")
		if refusal == "" {
			if listed {
				t.Errorf("%s has a delivery and is listed without one", s.ID)
			}
			continue
		}
		if !listed {
			t.Errorf("%s is not explained in %s", s.ID, servicesDocument)
			continue
		}
		reason, known := why[refusal]
		if !known || cells[0] != s.Label || !strings.HasPrefix(cells[2], reason) || len(cells[2]) < 10 || len(cells[3]) < 10 ||
			!strings.HasPrefix(cells[4], "Planned") && !strings.HasPrefix(cells[4], "Not planned") {
			t.Errorf("%s (%s) is explained as %q", s.ID, refusal, cells)
		}
	}
	for id := range explained {
		t.Errorf("%s is explained but not in the catalogue", id)
	}
}

// The published matrix is the catalogue, so neither can change alone.
func TestDocumentListsTheCatalogue(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(servicesDocument)
	if err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, s := range Catalogue() {
		want = append(want, documentRow(s))
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "| [") {
			got = append(got, line)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("replace the rows of %s with:\n%s", servicesDocument, strings.Join(want, "\n"))
	}
}

// The steps for the host print a whole setting only for a service that has one
// way to write it.
func TestSettingLinesUseKnownSettings(t *testing.T) {
	t.Parallel()
	for _, s := range Catalogue() {
		for role := range s.Write {
			line := strings.ToLower(s.SettingLine(role, "/x"))
			known := false
			for _, r := range s.Rules {
				for _, name := range [][]string{r.Cert, r.Key, r.Chain}[role] {
					known = known || strings.HasPrefix(line, strings.ToLower(name))
				}
			}
			if !known || strings.Count(s.Write[role], "*") != 1 || !strings.Contains(line, "/x") {
				t.Errorf("%s: %q is not a setting of the catalogue", s.ID, s.Write[role])
			}
		}
		if len(s.Write) > 0 && s.SettingLine(len(s.Write), "/x") != "" {
			t.Errorf("%s: a role without a setting has a line", s.ID)
		}
	}
}
