package installer

import (
	"bufio"
	"bytes"
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

const (
	answersPath = "/root/names.json"
	newName     = "console.example.net"
	newURL      = "https://console.example.net:8443"
	newAnswers  = `{"allowed_hosts":["127.0.0.1","console.example.net"],"public_url":"https://console.example.net:8443"}`
)

func namedHost(t *testing.T) *fakeHost {
	t.Helper()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	return h
}

func giveAnswers(h *fakeHost, data string) {
	h.files[answersPath] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(data)}
}

func reconfigureHost(h *fakeHost, in string, r reconfigureRequest) (string, error) {
	var buf bytes.Buffer
	c := command{host: h, in: bufio.NewScanner(strings.NewReader(in)), out: &buf, clk: fakeClock()}
	err := c.reconfigure(context.Background(), r)
	return buf.String(), err
}

func applyAnswers(h *fakeHost, data string) (string, error) {
	giveAnswers(h, data)
	return runHost(h, "", "reconfigure", "--answers", answersPath)
}

func readState(t *testing.T, h *fakeHost) *installState {
	t.Helper()
	s, err := (&command{host: h}).state()
	require(t, err)
	return s
}

func recordedNames(t *testing.T, h *fakeHost) namesRecord {
	t.Helper()
	r, err := (&command{host: h}).readNames()
	require(t, err)
	return r
}

// editConfig is a hand edit of the managed configuration: root writes the file.
func editConfig(t *testing.T, h *fakeHost, pairs ...string) {
	t.Helper()
	f := h.files[configPath]
	text := string(f.data)
	for i := 0; i < len(pairs); i += 2 {
		if !strings.Contains(text, pairs[i]) {
			t.Fatalf("configuration lacks %q: %s", pairs[i], text)
		}
		text = strings.Replace(text, pairs[i], pairs[i+1], 1)
	}
	f.data = []byte(text)
	h.files[configPath] = f
}

const installedHosts = "\"allowed_hosts\": [\n    \"127.0.0.1\"\n  ]"
const noPublicURL = `"public_url": ""`
const noDevices = `"device_allow_cidrs": null`

// handEdit is what was done on the lab container.
func handEdit(t *testing.T, h *fakeHost) {
	t.Helper()
	editConfig(t, h, installedHosts, `"allowed_hosts": ["127.0.0.1", "console.example.net"]`,
		noPublicURL, `"public_url": "`+newURL+`"`, noDevices, `"device_allow_cidrs": ["10.1.2.0/24"]`)
}

func TestReconfigureChangesOnlyTheTwoValuesAndRestarts(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	editConfig(t, h, noDevices, `"device_allow_cidrs":    [ "10.1.2.0/24" ]`)
	f := h.files[configPath]
	f.owner = owner{0, 991}
	h.files[configPath] = f
	before := string(f.data)
	h.withoutCertificate = []string{newName}
	out, err := applyAnswers(h, newAnswers)
	require(t, err)
	want := strings.Replace(before, installedHosts, "\"allowed_hosts\": [\n    \"127.0.0.1\",\n    \"console.example.net\"\n  ]", 1)
	want = strings.Replace(want, noPublicURL, `"public_url": "`+newURL+`"`, 1)
	got := h.files[configPath]
	if string(got.data) != want {
		t.Fatalf("configuration changed beyond the two values:\n%s\nwant:\n%s", got.data, want)
	}
	if got.mode != 0o640 || got.owner != (owner{0, 991}) {
		t.Fatalf("mode or owner changed: %v %v", got.mode, got.owner)
	}
	s, rec := readState(t, h), recordedNames(t, h)
	if !slices.Equal(s.Answers.AllowedHosts, []string{"127.0.0.1", newName}) || rec.PublicURL != newURL || rec.Pending != nil || h.files[namesPath].mode != 0o600 {
		t.Fatalf("record not updated: %+v %+v", s.Answers, rec)
	}
	if !bytes.Equal(h.restartedWith, got.data) {
		t.Fatal("the server was not restarted on the new configuration")
	}
	for _, text := range []string{
		`before: allowed_hosts ["127.0.0.1"], public_url "" (not set)`,
		`after: allowed_hosts ["127.0.0.1" "console.example.net"]`,
		"checked at the next start", "Restarting vernimpd", `It has no certificate for ["console.example.net"]`, "Entra",
	} {
		if !strings.Contains(out, text) {
			t.Errorf("output lacks %q:\n%s", text, out)
		}
	}
	out, err = runHost(h, "", "status")
	require(t, err)
	if strings.Contains(out, "Drift") {
		t.Fatal("drift after reconfigure", out)
	}
	writes := len(h.writes)
	out, err = applyAnswers(h, newAnswers)
	require(t, err)
	if len(h.writes) != writes || !strings.Contains(out, "Nothing to change") {
		t.Fatal("the same answers wrote again", h.writes[writes:], out)
	}
}

func TestReconfigureAbsentKeyKeepsTheValueAndWarns(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	_, err := applyAnswers(h, newAnswers)
	require(t, err)
	out, err := applyAnswers(h, `{"public_url":""}`)
	require(t, err)
	s, rec := readState(t, h), recordedNames(t, h)
	if len(s.Answers.AllowedHosts) != 2 || rec.PublicURL != "" || !strings.Contains(string(h.files[configPath].data), noPublicURL) {
		t.Fatalf("absent allowed_hosts changed: %+v %+v %s", s.Answers, rec, out)
	}
	giveAnswers(h, `{"allowed_hosts":["10.9.9.9","127.0.0.1"],"public_url":"https://10.9.9.9"}`)
	out, err = runHost(h, "", "reconfigure", "--answers", answersPath, "--allow-name-first")
	require(t, err)
	for _, text := range []string{`the first name is "10.9.9.9", not the listen address "127.0.0.1"`, "uses port 443", `removed "console.example.net"`} {
		if !strings.Contains(strings.ToLower(out), strings.ToLower(text)) {
			t.Errorf("output lacks %q:\n%s", text, out)
		}
	}
}

func TestReconfigureStoppedServiceIsNotStarted(t *testing.T) {
	t.Parallel()
	for _, active := range []string{"inactive", "failed"} {
		t.Run(active, func(t *testing.T) {
			h := namedHost(t)
			u := h.states[units[0]]
			u.active = active
			h.states[units[0]] = u
			writes := len(h.writes)
			out, err := applyAnswers(h, newAnswers)
			require(t, err)
			for _, w := range h.writes[writes:] {
				if strings.Contains(w, units[0]) {
					t.Fatalf("a stopped service was touched: %q", w)
				}
			}
			if h.states[units[0]].active != active || !strings.Contains(out, "is not running and will not be started") || recordedNames(t, h).PublicURL != newURL {
				t.Fatal(out)
			}
		})
	}
}

func TestReconfigureRefusesWithoutWriting(t *testing.T) {
	t.Parallel()
	many := make([]string, 33)
	for i := range many {
		many[i] = `"h` + strings.Repeat("a", i+1) + `.example.net"`
	}
	for name, test := range map[string]struct {
		answers string
		prepare func(*testing.T, *fakeHost)
		want    string
	}{
		"bad name":         {`{"allowed_hosts":["bad name"]}`, nil, "unique DNS names"},
		"wildcard":         {`{"allowed_hosts":["*.example.net"]}`, nil, "unique DNS names"},
		"duplicate":        {`{"allowed_hosts":["a.example.net","A.example.net"]}`, nil, "unique DNS names"},
		"too many":         {`{"allowed_hosts":[` + strings.Join(many, ",") + `]}`, nil, "at most 32"},
		"empty list":       {`{"allowed_hosts":[]}`, nil, "at least one"},
		"http":             {`{"public_url":"http://127.0.0.1:8443"}`, nil, "HTTPS origin"},
		"path":             {`{"public_url":"https://127.0.0.1:8443/console"}`, nil, "HTTPS origin"},
		"credentials":      {`{"public_url":"https://user:hunter2@127.0.0.1"}`, nil, "HTTPS origin"},
		"query":            {`{"public_url":"https://127.0.0.1/?token=hunter2"}`, nil, "HTTPS origin"},
		"host not allowed": {`{"public_url":"https://other.example.net"}`, nil, "not in allowed_hosts"},
		"url host removed": {`{"allowed_hosts":["127.0.0.1"]}`, func(t *testing.T, h *fakeHost) { _, err := applyAnswers(h, newAnswers); require(t, err) }, "not in allowed_hosts"},
		"no key":           {`{}`, nil, "device_allow_cidrs and scan_allow_cidrs"},
		"listen":           {`{"listen":"127.0.0.1:9000","public_url":""}`, nil, "nothing else"},
		"not json":         {`hunter2`, nil, "JSON object"},
		"listen edited": {newAnswers, func(t *testing.T, h *fakeHost) {
			editConfig(t, h, `"listen": "127.0.0.1:8443"`, `"listen": "127.0.0.1:9443"`)
		}, `Put back "listen": "127.0.0.1:8443" and`},
		"tls configured": {newAnswers, func(t *testing.T, h *fakeHost) {
			editConfig(t, h, `"tls_cert": ""`, `"tls_cert": "/x"`, `"tls_key": ""`, `"tls_key": "/y"`)
		}, `Put back "tls_cert": "", "tls_key": "" and run the command again. From its next start, the server uses a certificate of VERNIMP`},
		"database edited": {newAnswers, func(t *testing.T, h *fakeHost) {
			editConfig(t, h, `/var/lib/vernimp/vernimp.db`, `/var/lib/vernimp/other.db`)
		}, `Put back "database": "/var/lib/vernimp/vernimp.db" and`},
		"key twice":       {newAnswers, func(t *testing.T, h *fakeHost) { editConfig(t, h, noPublicURL, noPublicURL+`, "Public_URL": ""`) }, "twice"},
		"unknown key":     {newAnswers, func(t *testing.T, h *fakeHost) { editConfig(t, h, noPublicURL, noPublicURL+`, "surprise": 1`) }, "not a server configuration"},
		"config writable": {newAnswers, func(t *testing.T, h *fakeHost) { f := h.files[configPath]; f.mode = 0o660; h.files[configPath] = f }, "missing or unsafe"},
		"config not root": {newAnswers, func(t *testing.T, h *fakeHost) {
			f := h.files[configPath]
			f.owner = serviceOwner
			h.files[configPath] = f
		}, "missing or unsafe"},
		"pending install": {newAnswers, func(t *testing.T, h *fakeHost) {
			s := readState(t, h)
			s.Phase = initialized
			require(t, (&command{host: h}).save(s))
		}, "no completed installation"},
		"unfinished update": {newAnswers, func(t *testing.T, h *fakeHost) {
			f := fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(`{"phase":"switching"}`)}
			h.files[UpdaterJournal] = f
		}, "update is unfinished"},
		"unsafe record": {newAnswers, func(t *testing.T, h *fakeHost) {
			h.files[namesPath] = fakeEntry{fileState: fileState{mode: 0o640, owner: rootOwner, links: 1}, data: []byte(`{"public_url":""}`)}
		}, "root-owned private file"},
		"foreign unit": {newAnswers, func(t *testing.T, h *fakeHost) {
			delete(h.files, unitDir+units[0])
			h.states[units[0]] = unitState{load: "loaded", active: "active", fragment: "/lib/other.service"}
		}, "outside the installer-managed"},
		"answers link": {newAnswers, func(t *testing.T, h *fakeHost) {
			f := h.files[answersPath]
			f.mode = fs.ModeSymlink
			h.files[answersPath] = f
		}, "root-owned file"},
		"answers writable": {newAnswers, func(t *testing.T, h *fakeHost) { f := h.files[answersPath]; f.mode = 0o606; h.files[answersPath] = f }, "root-owned file"},
		"answers of another user": {newAnswers, func(t *testing.T, h *fakeHost) {
			f := h.files[answersPath]
			f.owner = serviceOwner
			h.files[answersPath] = f
		}, "root-owned file"},
		"answers hard link": {newAnswers, func(t *testing.T, h *fakeHost) { f := h.files[answersPath]; f.links = 2; h.files[answersPath] = f }, "root-owned file"},
		"answers missing":   {newAnswers, func(t *testing.T, h *fakeHost) { delete(h.files, answersPath) }, "root-owned file"},
	} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			giveAnswers(h, test.answers)
			if test.prepare != nil {
				test.prepare(t, h)
				if _, ok := h.files[answersPath]; ok && !strings.HasPrefix(name, "answers") {
					giveAnswers(h, test.answers)
				}
			}
			writes := len(h.writes)
			out, err := runHost(h, "", "reconfigure", "--answers", answersPath)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("want %q, got %v\n%s", test.want, err, out)
			}
			if len(h.writes) != writes {
				t.Fatalf("a refusal wrote: %v", h.writes[writes:])
			}
			if strings.Contains(out+err.Error(), "hunter2") {
				t.Fatal("a refused value was echoed", out, err)
			}
		})
	}
}

func TestReconfigureCommandGates(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	giveAnswers(h, newAnswers)
	writes := len(h.writes)
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"reconfigure"}, "needs a terminal or --answers"},
		{[]string{"reconfigure", "--adopt", "--answers", answersPath}, "does not take --answers"},
		{[]string{"reconfigure", "--purge"}, "does not accept --purge"},
		{[]string{"status", "--adopt"}, "does not accept --adopt"},
		{[]string{"status", "--allow-name-first"}, "does not accept --allow-name-first"},
		{[]string{"repair", "--allow-name-first"}, "does not accept --allow-name-first"},
	} {
		if _, err := runHost(h, "yes\n", test.args...); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%v: %v", test.args, err)
		}
	}
	h.facts.root = false
	if _, err := runHost(h, "", "reconfigure", "--adopt"); err == nil || !strings.Contains(err.Error(), "as root") {
		t.Error("not root", err)
	}
	if len(h.writes) != writes {
		t.Fatalf("wrote: %v", h.writes[writes:])
	}
}

func TestReconfigureOnATerminalAsksAndConfirms(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	writes := len(h.writes)
	terminal := reconfigureRequest{terminal: true}
	typed := "127.0.0.1, Console.Example.NET\n" + newURL + "/\n\n\n"
	for _, answer := range []string{"no\n", "y\n", "\n", ""} {
		if _, err := reconfigureHost(h, typed+answer, terminal); err == nil || !strings.Contains(err.Error(), "not confirmed") {
			t.Fatalf("%q confirmed: %v", answer, err)
		}
	}
	giveAnswers(h, newAnswers)
	if _, err := reconfigureHost(h, "\n", reconfigureRequest{terminal: true, answers: answersPath}); err == nil {
		t.Fatal("answers on a terminal were applied without confirmation")
	}
	out, err := reconfigureHost(h, "\n\n\n\n", terminal)
	require(t, err)
	if len(h.writes) != writes || !strings.Contains(out, "Nothing to change") {
		t.Fatal("wrote without confirmation", h.writes[writes:], out)
	}
	_, err = reconfigureHost(h, typed+"yes\n", terminal)
	require(t, err)
	if got := recordedNames(t, h).PublicURL; got != newURL || !slices.Equal(readState(t, h).Answers.AllowedHosts, []string{"127.0.0.1", newName}) {
		t.Fatalf("not applied or not canonical: %q", got)
	}
	_, err = reconfigureHost(h, "\n-\n\n\nyes\n", terminal)
	require(t, err)
	if recordedNames(t, h).PublicURL != "" {
		t.Fatal("- did not clear public_url")
	}
}

// Every write of a change, the restart included, is interrupted before and after
// it, as a crash. Running the same command again must finish it.
func TestReconfigureCrashAtEveryWriteIsFinishedByRunningAgain(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	prepare := func() *fakeHost {
		h := fresh(t)
		installHost(t, h, d)
		giveAnswers(h, newAnswers)
		return h
	}
	done := prepare()
	offset := len(done.writes)
	_, err := applyAnswers(done, newAnswers)
	require(t, err)
	steps := done.writes[offset:]
	if !slices.Equal(steps, []string{"write " + namesPath, "write " + configPath, "write " + statePath, "restart " + units[0], "write " + namesPath}) {
		t.Fatalf("unexpected steps %v", steps)
	}
	for i, step := range steps {
		for _, after := range []bool{false, true} {
			h := prepare()
			h.fail, h.after, h.dies = len(h.writes)+i+1, after, true
			_, err := applyAnswers(h, newAnswers)
			if err == nil {
				t.Fatalf("%d %s after=%t: not interrupted", i, step, after)
			}
			h.fail, h.dies = 0, false
			_, err = applyAnswers(h, newAnswers)
			require(t, err)
			config := h.files[configPath].data
			if !bytes.Equal(config, done.files[configPath].data) || !bytes.Equal(h.restartedWith, config) {
				t.Fatalf("%d %s after=%t: configuration or restart not finished:\n%s", i, step, after, config)
			}
			rec := recordedNames(t, h)
			if rec.Pending != nil || rec.PublicURL != newURL || !slices.Equal(readState(t, h).Answers.AllowedHosts, []string{"127.0.0.1", newName}) {
				t.Fatalf("%d %s after=%t: record %+v", i, step, after, rec)
			}
		}
	}
}

// interrupted leaves the change journalled and nothing else done.
func interrupted(t *testing.T, h *fakeHost) {
	t.Helper()
	h.fail, h.after, h.dies = len(h.writes)+1, true, true
	if _, err := applyAnswers(h, newAnswers); err == nil {
		t.Fatal("not interrupted")
	}
	h.fail, h.after, h.dies = 0, false, false
	if recordedNames(t, h).Pending == nil {
		t.Fatal("no journal")
	}
}

func TestUnfinishedReconfigureIsReportedAndGuardsOthers(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	interrupted(t, h)
	out, err := runHost(h, "", "status")
	if err == nil || !strings.Contains(out, "is unfinished; run `vernimp-installer reconfigure`") {
		t.Fatal(err, out)
	}
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	writes := len(h.writes)
	out, err = runHost(h, "", "install", "--release", d)
	if err == nil || !strings.Contains(out, "change of the console's names is unfinished") || len(h.writes) != writes {
		t.Fatal("install passed an unfinished change", err, out)
	}
	// The retained installation can finish it, with no service to restart.
	_, err = applyAnswers(h, newAnswers)
	require(t, err)
	_, err = runHost(h, "", "install", "--release", d)
	require(t, err)
}

func TestUnfinishedReconfigureDoesNotOverwriteALaterEdit(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	interrupted(t, h)
	editConfig(t, h, installedHosts, `"allowed_hosts": ["127.0.0.1", "third.example.net"]`)
	edited := string(h.files[configPath].data)
	writes := len(h.writes)
	if _, err := applyAnswers(h, newAnswers); err == nil || !strings.Contains(err.Error(), "--adopt") {
		t.Fatal(err)
	}
	if len(h.writes) != writes || string(h.files[configPath].data) != edited {
		t.Fatal("overwrote a later edit", h.writes[writes:])
	}
	out, err := runHost(h, "", "reconfigure", "--adopt")
	require(t, err)
	rec := recordedNames(t, h)
	if rec.Pending != nil || !strings.Contains(out, "abandoned") || !slices.Equal(readState(t, h).Answers.AllowedHosts, []string{"127.0.0.1", "third.example.net"}) {
		t.Fatal(rec, out)
	}
}

func TestReconfigureRefusesAnInvalidJournal(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	interrupted(t, h)
	f := h.files[namesPath]
	f.data = bytes.ReplaceAll(f.data, []byte(`"console.example.net"`), []byte(`"bad name"`))
	h.files[namesPath] = f
	writes := len(h.writes)
	if _, err := applyAnswers(h, newAnswers); err == nil || !strings.Contains(err.Error(), "record is invalid") || len(h.writes) != writes {
		t.Fatal(err, h.writes[writes:])
	}
}

func TestRestartFailureIsReportedAndCanBeUndone(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	h.fail = len(h.writes) + 4 // the restart
	if _, err := applyAnswers(h, newAnswers); err == nil || !strings.Contains(err.Error(), "could not be restarted") {
		t.Fatal(err)
	}
	h.fail = 0
	if recordedNames(t, h).Pending != nil {
		t.Fatal("a failed restart left the journal; the names could not be changed back")
	}
	_, err := applyAnswers(h, `{"allowed_hosts":["127.0.0.1"],"public_url":""}`)
	require(t, err)
}

func TestReadinessFailureAfterRestartSaysSo(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	h.probeError = errInterrupt
	if _, err := applyAnswers(h, newAnswers); err == nil || !strings.Contains(err.Error(), "readiness could not be verified") || !strings.Contains(err.Error(), "restore the previous settings") {
		t.Fatal(err)
	}
	if recordedNames(t, h).Pending != nil || recordedNames(t, h).PublicURL != newURL {
		t.Fatal("not recorded")
	}
}

func TestStatusReportsAHandEditAndAdoptRecordsIt(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	handEdit(t, h)
	edited := h.files[configPath]
	writes := len(h.writes)
	out, err := runHost(h, "", "status")
	if err == nil || len(h.writes) != writes {
		t.Fatal("no drift, or status wrote", err)
	}
	for _, text := range []string{
		`allowed_hosts is ["127.0.0.1" "console.example.net"], recorded ["127.0.0.1"]`,
		`public_url is "https://console.example.net:8443", recorded "" (not set)`,
		"reconfigure --adopt",
	} {
		if !strings.Contains(out, text) {
			t.Errorf("status lacks %q:\n%s", text, out)
		}
	}
	out, err = runHost(h, "", "reconfigure", "--adopt")
	require(t, err)
	// The hand edit includes the device list, so that is recorded too.
	if !slices.Equal(h.writes[writes:], []string{"write " + statePath, "write " + settingsPath, "write " + namesPath}) {
		t.Fatalf("adopt did more than record: %v", h.writes[writes:])
	}
	if !bytes.Equal(h.files[configPath].data, edited.data) || h.files[configPath].fileState != edited.fileState || !strings.Contains(out, "not restarted") {
		t.Fatal("adopt touched the configuration", out)
	}
	// What the updater requires of the two.
	if !slices.Equal(readState(t, h).Answers.AllowedHosts, []string{"127.0.0.1", newName}) || recordedNames(t, h).PublicURL != newURL {
		t.Fatal("not recorded")
	}
	out, err = runHost(h, "", "status")
	require(t, err)
	writes = len(h.writes)
	out, err = runHost(h, "", "reconfigure", "--adopt")
	require(t, err)
	if len(h.writes) != writes || !strings.Contains(out, "Nothing to adopt") {
		t.Fatal(out)
	}
}

func TestStatusDoesNotPrintCredentialsFromTheFile(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	editConfig(t, h, noPublicURL, `"public_url": "https://user:hunter2@127.0.0.1"`)
	out, err := runHost(h, "", "status")
	if err == nil || strings.Contains(out, "hunter2") || !strings.Contains(out, "not shown") {
		t.Fatal(err, out)
	}
	out, err = runHost(h, "", "reconfigure", "--adopt")
	if err == nil || strings.Contains(out+err.Error(), "hunter2") {
		t.Fatal(err, out)
	}
}

func TestAdoptRefusesWithoutRecording(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		old, new, want string
	}{
		"foreign public host": {noPublicURL, `"public_url": "https://other.example.net"`, "do not pass validation"},
		"bad host":            {installedHosts, `"allowed_hosts": ["bad name"]`, "do not pass validation"},
		"not canonical":       {installedHosts, `"allowed_hosts": ["Console.Example.net"]`, `must be written as ["console.example.net"]`},
		"listen":              {`"listen": "127.0.0.1:8443"`, `"listen": "127.0.0.1:9443"`, `Put back "listen": "127.0.0.1:8443" and`},
	} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			editConfig(t, h, test.old, test.new)
			writes := len(h.writes)
			if _, err := runHost(h, "", "reconfigure", "--adopt"); err == nil || !strings.Contains(err.Error(), test.want) || len(h.writes) != writes {
				t.Fatal(err, h.writes[writes:])
			}
		})
	}
	h := namedHost(t)
	handEdit(t, h)
	writes := len(h.writes)
	if _, err := reconfigureHost(h, "no\n", reconfigureRequest{adopt: true, terminal: true}); err == nil || len(h.writes) != writes {
		t.Fatal("adopted without confirmation", err)
	}
}

func TestAdoptCrashAtEveryWriteIsFinishedByRunningAgain(t *testing.T) {
	t.Parallel()
	for i := range 2 {
		for _, after := range []bool{false, true} {
			h := namedHost(t)
			handEdit(t, h)
			h.fail, h.after, h.dies = len(h.writes)+i+1, after, true
			if _, err := runHost(h, "", "reconfigure", "--adopt"); err == nil {
				t.Fatal("not interrupted")
			}
			h.fail, h.dies = 0, false
			_, err := runHost(h, "", "reconfigure", "--adopt")
			require(t, err)
			_, err = runHost(h, "", "status")
			require(t, err)
		}
	}
}

func TestReconfigureRecordsAHandEditItKeeps(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	handEdit(t, h)
	// The same values as in the file: nothing to write there, only to record,
	// and a restart so that the server certainly runs with them.
	edited := h.files[configPath]
	writes := len(h.writes)
	out, err := applyAnswers(h, newAnswers)
	require(t, err)
	if !strings.Contains(out, "edited after the installer last recorded it") || !slices.Equal(h.writes[writes:], []string{"write " + namesPath, "write " + statePath, "write " + settingsPath, "restart " + units[0], "write " + namesPath}) {
		t.Fatal(h.writes[writes:], out)
	}
	if !bytes.Equal(h.files[configPath].data, edited.data) {
		t.Fatal("the configuration was rewritten")
	}
	_, err = runHost(h, "", "status")
	require(t, err)
}

func TestNewerReleaseInstallsOnRetainedDataAfterReconfigureAndAdopt(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*testing.T, *fakeHost){
		"reconfigure": func(t *testing.T, h *fakeHost) { _, err := applyAnswers(h, newAnswers); require(t, err) },
		"adopt": func(t *testing.T, h *fakeHost) {
			handEdit(t, h)
			_, err := runHost(h, "", "reconfigure", "--adopt")
			require(t, err)
		},
		"adopt after uninstall": func(t *testing.T, h *fakeHost) {
			handEdit(t, h)
			_, err := runHost(h, "", "uninstall")
			require(t, err)
			out, err := runHost(h, "", "install", "--release", releaseVersion(t, "1.2.4", ""))
			if err == nil || !strings.Contains(out, "reconfigure --adopt") {
				t.Fatal("a hand edit was accepted, or the refusal gives no way out", err, out)
			}
			out, err = runHost(h, "", "status")
			if err == nil || !strings.Contains(out, "Drift: "+configPath) {
				t.Fatal("a retained installation's drift is not reported", out)
			}
			_, err = runHost(h, "", "reconfigure", "--adopt")
			require(t, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			change(t, h)
			config := string(h.files[configPath].data)
			_, err := runHost(h, "", "uninstall")
			require(t, err)
			out, err := runHost(h, "", "install", "--release", releaseVersion(t, "1.2.4", ""))
			if err != nil {
				t.Fatal(err, out)
			}
			s := readState(t, h)
			if s.Phase != installed || s.Version != "1.2.4" || string(h.files[configPath].data) != config || !slices.Equal(s.Answers.AllowedHosts, []string{"127.0.0.1", newName}) {
				t.Fatal("not installed on the retained configuration", s)
			}
		})
	}
}

func TestPurgeRemovesTheNamesRecord(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	_, err := applyAnswers(h, newAnswers)
	require(t, err)
	delete(h.files, answersPath)
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	require(t, purge(h))
	if _, ok := h.files[namesPath]; ok {
		t.Fatal("the names record survived a purge")
	}
}

func TestSetNames(t *testing.T) {
	t.Parallel()
	two := consoleNames{AllowedHosts: []string{"a.example.net", "::1"}, PublicURL: "https://a.example.net"}
	for name, test := range map[string]struct{ in, want string }{
		"one line": {
			`{"allowed_hosts":["x"],"public_url":"","listen":"l"}`,
			`{"allowed_hosts":["a.example.net", "::1"],"public_url":"https://a.example.net","listen":"l"}`,
		},
		"url first, indented": {
			"{\r\n\t\"public_url\" : \"https://x\",\r\n\t\"allowed_hosts\" : [\r\n\t\t\"x\"\r\n\t]\r\n}\r\n",
			"{\r\n\t\"public_url\" : \"https://a.example.net\",\r\n\t\"allowed_hosts\" : [\n\t  \"a.example.net\",\n\t  \"::1\"\n\t]\r\n}\r\n",
		},
		"other case of a key": {
			`{"Allowed_Hosts":["x"],"PUBLIC_URL":""}`,
			`{"Allowed_Hosts":["a.example.net", "::1"],"PUBLIC_URL":"https://a.example.net"}`,
		},
		"missing url": {
			"{\n  \"allowed_hosts\": [\"a.example.net\", \"::1\"]\n}\n",
			"{\n  \"allowed_hosts\": [\"a.example.net\", \"::1\"],\n  \"public_url\": \"https://a.example.net\"\n}\n",
		},
	} {
		got, err := setNames([]byte(test.in), two)
		require(t, err)
		if string(got) != test.want {
			t.Errorf("%s:\n%q\nwant\n%q", name, got, test.want)
		}
	}
	for _, bad := range []string{
		`{"allowed_hosts":["x"],"allowed_hosts":["y"]}`,
		`{"public_url":"","Public_Url":""}`,
		`{"unknown":1}`,
		`[]`,
	} {
		if _, err := setNames([]byte(bad), two); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestReinstallRefusesAnEditedIdentity(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string][]string{
		"database":        {`/var/lib/vernimp/vernimp.db`, `/var/lib/vernimp/other.db`},
		"kek_source_file": {`/etc/vernimp/kek`, `/etc/vernimp/other`},
		"tls_cert":        {`"tls_cert": ""`, `"tls_cert": "/x"`},
	} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			_, err := runHost(h, "", "uninstall")
			require(t, err)
			editConfig(t, h, edit...)
			writes := len(h.writes)
			out, err := runHost(h, "", "install", "--release", releaseVersion(t, "1.2.4", ""))
			if err == nil || !strings.Contains(out, "Put back \""+name+"\": ") || len(h.writes) != writes {
				t.Fatal("installed over an edited identity", err, out)
			}
		})
	}
}
