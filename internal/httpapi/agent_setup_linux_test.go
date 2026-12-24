package httpapi

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The script itself, in a shell, with stand-ins for everything that would touch
// the computer: root, the host name, the download and the agent.
func TestLinuxSetupScriptRuns(t *testing.T) {
	t.Parallel()
	const agent = "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$SEEN\"\ncp vernimp-setup.json \"$SEEN.json\"\nfor last in \"$@\"; do :; done\n[ ! -f \"$last\" ] || cp \"$last\" \"$SEEN.code\"\nexit ${AGENT_EXIT:-0}\n"
	for _, test := range []struct {
		name, host, program string
		args                []string
		env                 string
		exit                int
		seen                []string
		says                string
		without             string
	}{
		{name: "a new computer", host: "WEB01.example.test", program: agent, seen: []string{"--hostname", "web01.example.test"}},
		{name: "a name was given", host: "web01", program: agent, args: []string{"--hostname", "a.example.test"}, seen: []string{"--hostname", "a.example.test"}},
		{name: "a code file", host: "web01.example.test", program: agent, args: []string{"--code-file", "/run/code"}, seen: []string{"--hostname", "web01.example.test", "--code-file", "/run/code"}},
		{name: "a short name and nobody to ask", host: "web01", program: agent, exit: 1, says: "Add --hostname NAME."},
		{name: "localhost", host: "localhost.localdomain", program: agent, exit: 1, says: "Add --hostname NAME."},
		{name: "a code and nobody to ask", host: "web01.example.test", program: agent, args: []string{"--ask-code"}, exit: 1, says: "Use --code-file instead."},
		{name: "another program", host: "web01.example.test", program: agent + "#", exit: 1, says: "Nothing was installed."},
		{name: "no curl", host: "web01.example.test", program: agent, without: "curl", exit: 1, says: "curl is missing. Install it"},
		{name: "no sha256sum", host: "web01.example.test", program: agent, without: "sha256sum", exit: 1, says: "sha256sum is missing. Install it"},
		{name: "the agent fails", host: "web01.example.test", program: agent, env: "AGENT_EXIT=7", exit: 7, seen: []string{"--hostname", "web01.example.test"}},
	} {
		dir := t.TempDir()
		served, seen, work := filepath.Join(dir, "served"), filepath.Join(dir, "seen"), filepath.Join(dir, "work")
		if err := os.WriteFile(served, []byte(test.program), 0o600); err != nil {
			t.Fatal(err)
		}
		script := strings.NewReplacer("@MACHINES@", fmt.Sprintf("x86_64) file=amd64 sum=%x ;;", sha256.Sum256([]byte(agent))), "@CONFIG@", `{"rootPem":"$HOME \n"}`,
			"@URL@", "https://worker.example.test/s", "@ROOT@", "r00t", "/usr/local/lib/vernimp-setup", work, "/etc/vernimp-agent", dir).Replace(linuxSetupScript)
		stands := fmt.Sprintf("id() { echo 0; }\nuname() { echo x86_64; }\nhostname() { echo %s; }\ncurl() { for u in \"$@\"; do :; done; [ \"$u\" = https://worker.example.test/s.amd64 ] && cp %s vernimp-agent; }\n", test.host, served)
		if test.without != "" {
			stands += fmt.Sprintf("command() { [ \"$2\" != %s ]; }\n", test.without)
		}
		cmd := exec.Command("sh", append([]string{"-c", stands + script, "vernimp"}, test.args...)...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SEEN=" + seen, test.env}
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil {
			t.Fatal(err)
		}
		if code := cmd.ProcessState.ExitCode(); code != test.exit || !strings.Contains(string(out), test.says) {
			t.Errorf("%s: exit %d, want %d\n%s", test.name, code, test.exit, out)
		}
		got, _ := os.ReadFile(seen)
		want := ""
		if test.seen != nil {
			want = strings.Join(append([]string{"install", "--setup", "./vernimp-setup.json", "--silent", "--root-sha256", "r00t"}, test.seen...), "\n") + "\n"
			if config, _ := os.ReadFile(seen + ".json"); string(config) != `{"rootPem":"$HOME \n"}`+"\n" {
				t.Errorf("%s: the settings changed: %s", test.name, config)
			}
		}
		if string(got) != want {
			t.Errorf("%s: the agent got %q, want %q", test.name, got, want)
		}
		if left, _ := filepath.Glob(work + "*"); len(left) != 0 {
			t.Errorf("%s: left %v", test.name, left)
		}
	}
	// An agent that is here keeps its name.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	start := strings.Index(linuxSetupScript, "given=")
	end := strings.Index(linuxSetupScript, "cat > vernimp-setup.json")
	out, err := exec.Command("sh", "-c", strings.ReplaceAll(linuxSetupScript[start:end], "/etc/vernimp-agent", dir)+`echo "[$*]"`).Output()
	if err != nil || string(out) != "[]\n" {
		t.Errorf("an agent that is here got %q, %v", out, err)
	}
}

// The line of the console, as the page builds it, in the shells that people
// paste it in. Its tools are stand-ins in a directory that is the whole PATH, so
// that a computer without one of them is one without that file.
func TestLinuxSetupLineRuns(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../web/static/views-hosts.js")
	if err != nil {
		t.Fatal(err)
	}
	_, code, ok := strings.Cut(string(page), "const linuxLine = (origin, root, digest, more = '') => [")
	code, _, ends := strings.Cut(code, "].join('; ');")
	if !ok || !ends {
		t.Fatal("the page builds the line in another way")
	}
	const script = "echo \"installs $*\"; exit 7"
	fill := strings.NewReplacer("${origin}", "https://a.example.test:9443", "${root}", "r00t", "${digest}", fmt.Sprintf("%x", sha256.Sum256([]byte(script))), "${more}", " --ask-code")
	var parts []string
	for _, part := range strings.Split(strings.TrimSpace(code), "\n") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, fill.Replace(strings.Trim(strings.TrimSuffix(part, ","), "'`")))
		}
	}
	line := strings.Join(parts, "; ")
	if strings.Contains(line, "${") || strings.Contains(line, "\n") {
		t.Fatalf("not one finished line: %s", line)
	}
	for _, test := range []struct {
		name, uid, served, without string
		exit                       int
		says                       string
		nots                       string
	}{
		{name: "root without sudo", uid: "0", served: script, without: "sudo", exit: 7, says: "installs --ask-code", nots: "VERNIMP:"},
		{name: "root with sudo", uid: "0", served: script, exit: 7, says: "installs --ask-code", nots: "as root:"},
		{name: "a user with sudo", uid: "1000", served: script, exit: 7, says: "as root: installs --ask-code"},
		{name: "a user without sudo", uid: "1000", served: script, without: "sudo", exit: 1, says: "Sign in as root", nots: "installs"},
		{name: "no curl", uid: "0", served: script, without: "curl", exit: 1, says: "If curl is missing, install it. Nothing was installed.", nots: "did not match"},
		{name: "curl fails after a part", uid: "0", served: "", exit: 1, says: "curl: (18) cut\nVERNIMP: The setup was not loaded.", nots: "did not match"},
		{name: "no sha256sum", uid: "0", served: script, without: "sha256sum", exit: 1, says: "sha256sum is missing", nots: "did not match"},
		{name: "another script", uid: "0", served: script + " ", exit: 1, says: "did not match", nots: "installs"},
	} {
		dir := t.TempDir()
		curl := "printf %s '" + test.served + "'"
		if test.served == "" {
			curl = "printf 'echo installs a part'; echo 'curl: (18) cut' >&2; exit 18"
		}
		for tool, does := range map[string]string{"id": "echo " + test.uid, "curl": curl, "sudo": "printf 'as root: '; exec \"$@\"", "sha256sum": "exec /usr/bin/sha256sum", "sh": "exec /bin/sh \"$@\""} {
			if tool == test.without {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, tool), []byte("#!/bin/sh\n"+does+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for _, shell := range []string{"/bin/sh", "/bin/bash"} {
			cmd := exec.Command(shell, "-c", line)
			cmd.Env = []string{"PATH=" + dir}
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != test.exit || !strings.Contains(string(out), test.says) || test.nots != "" && strings.Contains(string(out), test.nots) {
				t.Errorf("%s in %s: exit %d, want %d\n%s", test.name, shell, code, test.exit, out)
			}
		}
	}
}
