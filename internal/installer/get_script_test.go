package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const scriptPath = "../../deploy/get-vernimp.sh"

func scriptText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(scriptPath)
	require(t, err)
	return string(raw)
}

// The script and the server agree on where releases come from and where the
// installation keeps its records, and the script starts only when it is whole.
func TestGetScriptMatchesTheProduct(t *testing.T) {
	t.Parallel()
	text := scriptText(t)
	for name, want := range map[string]string{
		"page": "https://github.com/" + updates.PublicRepository, "state_file": statePath, "trust_file": updates.TrustPath, "installed": installerCommand, "releases": releases, "removal": removalTool,
		"api": "https://api.github.com",
	} {
		if !strings.Contains(text, "\n"+name+"="+want+"\n") {
			t.Errorf("%s is not %s", name, want)
		}
	}
	if strings.Contains(text, "\r") || strings.Count(text, "\nmain ") != 1 || !strings.HasSuffix(text, "\nmain \"$@\"\nexit\n}\n") {
		t.Error("the script must have LF line ends, start on its last lines and end with its group")
	}
	for _, unsafe := range []string{"--insecure", "--no-check-certificate", " -k ", "eval ", "http://api", "http://github"} {
		if strings.Contains(text, unsafe) {
			t.Errorf("the script contains %q", unsafe)
		}
	}
	packager, err := os.ReadFile("../../tools/package.ps1")
	require(t, err)
	// Installed servers refuse an archive with a file they do not know.
	if releasePath("deploy/get-vernimp.sh") || !regexp.MustCompile(`\$sourceOnlyDeploy = .*'deploy/get-vernimp\.sh'`).Match(packager) {
		t.Error("the script must stay outside the release archive")
	}
}

func TestGetScript(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "windows" { // the script installs on Linux only
		t.Run("signals", testScriptSignals)
		t.Run("recovery", testScriptRecovery)
		t.Run("installs the newest release", testScriptInstalls)
		t.Run("stops before anything runs", testScriptRefuses)
		t.Run("continues and recognises", testScriptRecords)
		t.Run("archive on this server", testScriptOffline)
		t.Run("with wget", testScriptWget)
	}
}

// A gitHub is a stand-in with one release, on this computer.
type gitHub struct {
	server  *httptest.Server
	mu      sync.Mutex
	paths   []string
	release map[string]any
	archive []byte
	// answer replaces the reply to a path.
	answer map[string]http.HandlerFunc
}

const getVersion = "1.4.2"

// folderMarker is what the script writes into its folder to know it again.
const folderMarker = ".made-by-get-vernimp"

// standInInstaller records how it was started, and what it can read.
const standInInstaller = "#!/bin/sh\n{ for a in \"$@\"; do printf '%s\\n' \"$a\"; done; printf 'input:'; cat; } >\"$RECORD\"\nexit \"${RESULT:-0}\"\n"

func newGitHub(t *testing.T) *gitHub {
	t.Helper()
	g := &gitHub{answer: map[string]http.HandlerFunc{}}
	var raw bytes.Buffer
	z := gzip.NewWriter(&raw)
	w := tar.NewWriter(z)
	body := standInInstaller
	require(t, w.WriteHeader(&tar.Header{Name: archiveRoot + "/vernimp-installer", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}))
	_, err := io.WriteString(w, body)
	require(t, err)
	require(t, w.Close())
	require(t, z.Close())
	g.archive = raw.Bytes()
	name := updates.AssetName(getVersion)
	g.release = map[string]any{
		"tag_name": "v" + getVersion, "draft": false, "prerelease": false,
		"body":   "Notes \"tag_name\": \"v9.9.9\" \\ {[ \"assets\": [{\"name\":\"" + name + "\",\"digest\":\"sha256:" + strings.Repeat("0", 64) + "\"}]\nüber",
		"assets": []any{map[string]any{"name": name, "state": "uploaded", "size": len(g.archive), "digest": "sha256:" + digest(g.archive), "uploader": map[string]any{"name": "someone"}}},
	}
	g.server = httptest.NewUnstartedServer(http.HandlerFunc(g.serve))
	g.server.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	g.server.StartTLS()
	t.Cleanup(g.server.Close)
	return g
}

func (g *gitHub) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.paths = append(g.paths, r.URL.Path)
	answer := g.answer[r.URL.Path]
	g.mu.Unlock()
	base := "/repos/" + updates.PublicRepository + "/releases/"
	switch file := "/" + updates.PublicRepository + "/releases/download/v" + getVersion + "/"; {
	case answer != nil:
		answer(w, r)
	case r.URL.Path == base+"latest", r.URL.Path == base+"tags/v"+getVersion:
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		_ = e.Encode(g.release)
	case r.URL.Path == file+updates.AssetName(getVersion):
		http.Redirect(w, r, g.server.URL+"/stored?signature=x", http.StatusFound)
	case r.URL.Path == file+updates.SignatureName(getVersion):
		_, _ = io.WriteString(w, "{}")
	case r.URL.Path == "/stored":
		_, _ = w.Write(g.archive)
	default:
		http.NotFound(w, r)
	}
}

func (g *gitHub) asset() map[string]any { return g.release["assets"].([]any)[0].(map[string]any) }

// A scriptRun is one server on which the script is started: the script with
// its fixed places moved into a private directory, and a record of the installer.
type scriptRun struct {
	t           *testing.T
	dir, record string
	env         []string
	script      string
	keeps       bool // something that is not the script's stands in its place
}

func newScriptRun(t *testing.T, g *gitHub) *scriptRun {
	t.Helper()
	dir := t.TempDir()
	r := &scriptRun{t: t, dir: dir, record: filepath.Join(dir, "record")}
	for _, d := range []string{"root", "etc", "bin", "systemd"} {
		require(t, os.Mkdir(filepath.Join(dir, d), 0o700))
	}
	r.stub("id", "echo 0")
	r.stub("uname", "case $1 in -m) echo x86_64 ;; *) echo Linux ;; esac")
	require(t, os.WriteFile(filepath.Join(dir, "terminal"), []byte("typed by a person\n"), 0o600))
	ca := filepath.Join(dir, "ca.pem")
	require(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: g.server.Certificate().Raw}), 0o600))
	r.script = scriptText(t)
	host := strings.TrimPrefix(g.server.URL, "https://")
	for name, value := range map[string]string{
		"api": g.server.URL, "page": g.server.URL + "/" + updates.PublicRepository, "repo": updates.PublicRepository, "asset_hosts": host, "stage_parent": dir + "/root", "state_file": dir + "/etc/state.json", "trust_file": dir + "/etc/keys.json", "releases": dir + "/releases",
		"installed": dir + "/installed", "lock_file": dir + "/lock", "systemd_dir": dir + "/systemd", "terminal": dir + "/terminal", "PATH": dir + "/bin:/usr/bin:/bin",
	} {
		line := regexp.MustCompile(`(?m)^` + name + `=.*$`)
		if !line.MatchString(r.script) {
			t.Fatal("the script has no line", name)
		}
		r.script = line.ReplaceAllLiteralString(r.script, name+"='"+value+"'")
	}
	r.env = []string{"CURL_CA_BUNDLE=" + ca, "SSL_CERT_FILE=" + ca, "RECORD=" + r.record, "HOME=" + dir}
	return r
}

func (r *scriptRun) stub(name, body string) {
	r.t.Helper()
	require(r.t, os.WriteFile(filepath.Join(r.dir, "bin", name), []byte("#!/bin/sh\n"+body+"\n"), 0o700))
}

func (r *scriptRun) state(phase, version string) {
	r.t.Helper()
	require(r.t, os.WriteFile(filepath.Join(r.dir, "etc", "state.json"), jsonFile(installState{Version: version, Phase: phase, Answers: defaults()}), 0o600))
}

// run pipes the script into sh, as the command in the guide does.
func (r *scriptRun) run(args ...string) (string, error) {
	cmd := exec.Command("/bin/sh", append([]string{"-s", "--"}, args...)...)
	cmd.Stdin, cmd.Env = strings.NewReader(r.script), r.env
	out, err := cmd.CombinedOutput()
	if _, left := os.Lstat(r.folder()); !os.IsNotExist(left) && !r.keeps {
		r.t.Errorf("the private folder was left behind: %v", left)
	}
	return string(out), err
}

// folder is where the script keeps what it downloads and unpacks.
func (r *scriptRun) folder() string { return filepath.Join(r.dir, "root", ".vernimp-setup") }

func (r *scriptRun) started() string {
	raw, _ := os.ReadFile(r.record)
	return string(raw)
}

func testScriptInstalls(t *testing.T) {
	t.Parallel()
	t.Run("with the terminal attached", func(t *testing.T) {
		g := newGitHub(t)
		r := newScriptRun(t, g)
		out, err := r.run("--verbose", "--names", "console.example.test, second.example.test")
		if err != nil {
			t.Fatal(err, out)
		}
		lines := strings.Split(r.started(), "\n")
		if len(lines) < 10 || lines[0] != "install" || lines[1] != "--release" || lines[3] != "--archive" || lines[5] != "--expect-sha256" || lines[6] != digest(g.archive) ||
			!slices.Equal(lines[7:10], []string{"--verbose", "--names", "console.example.test, second.example.test"}) || lines[10] != "input:typed by a person" {
			t.Fatalf("the installer was started with\n%s\n%s", r.started(), out)
		}
		wantAll(t, out, "VERNIMP "+getVersion, "matches the SHA-256 that GitHub publishes", "Unpacking the verified archive", "Checking the unpacked files")
	})
	t.Run("a named version", func(t *testing.T) {
		g := newGitHub(t)
		r := newScriptRun(t, g)
		g.release["prerelease"] = true // allowed when it is asked for by name
		if out, err := r.run("--version", "v"+getVersion); err != nil || r.started() == "" {
			t.Fatal(err, out)
		}
	})
	t.Run("without a terminal", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		require(t, os.Remove(filepath.Join(r.dir, "terminal")))
		if out, err := r.run("--unattended"); err != nil || !strings.HasSuffix(r.started(), "--unattended\ninput:") {
			t.Fatal(err, out, r.started())
		}
	})
	t.Run("the result of the installer is the result", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		r.env = append(r.env, "RESULT=7")
		var exit *exec.ExitError
		out, err := r.run("--version", getVersion)
		wantAll(t, out, "retry with:", "sudo sh -s -- --version "+getVersion, "No installer log")
		if !asExit(err, &exit) || exit.ExitCode() != 7 {
			t.Fatal(err)
		}
	})
	t.Run("the signature where keys are set", func(t *testing.T) {
		g := newGitHub(t)
		r := newScriptRun(t, g)
		require(t, os.WriteFile(filepath.Join(r.dir, "etc", "keys.json"), []byte("{}"), 0o600))
		if out, err := r.run(); err == nil || !strings.Contains(out, "accepts only signed releases") || r.started() != "" {
			t.Fatal("an unsigned release was started", err, out)
		}
		g.release["assets"] = append(g.release["assets"].([]any), map[string]any{"name": updates.SignatureName(getVersion), "state": "uploaded", "size": 2, "digest": "sha256:" + digest([]byte("{}"))})
		if out, err := r.run(); err != nil || !strings.Contains(r.started(), "\n--signature\n") {
			t.Fatal(err, out)
		}
	})
}

func asExit(err error, into **exec.ExitError) bool {
	e, ok := err.(*exec.ExitError)
	*into = e
	return ok
}

func testScriptRefuses(t *testing.T) {
	t.Parallel()
	latest := "/repos/" + updates.PublicRepository + "/releases/latest"
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	for name, tc := range map[string]struct {
		alter func(*gitHub, *scriptRun)
		args  []string
		want  string
	}{
		"changed bytes": {func(g *gitHub, _ *scriptRun) {
			g.archive = bytes.Clone(g.archive)
			g.archive[len(g.archive)-1] ^= 1
		}, nil, "is not the one GitHub publishes"},
		"cut off":           {func(g *gitHub, _ *scriptRun) { g.archive = g.archive[:len(g.archive)-9] }, nil, "incomplete"},
		"longer":            {func(g *gitHub, _ *scriptRun) { g.archive = append(bytes.Clone(g.archive), 0) }, nil, "larger than expected"},
		"no digest":         {func(g *gitHub, _ *scriptRun) { g.asset()["digest"] = nil }, nil, "publishes no SHA-256"},
		"other digest":      {func(g *gitHub, _ *scriptRun) { g.asset()["digest"] = "md5:" + strings.Repeat("0", 32) }, nil, "publishes no SHA-256"},
		"unfinished upload": {func(g *gitHub, _ *scriptRun) { g.asset()["state"] = "starter" }, nil, "publishes no SHA-256"},
		"no archive":        {func(g *gitHub, _ *scriptRun) { g.asset()["name"] = "vernimp-1.4.2.zip" }, nil, "has no usable archive"},
		"two archives":      {func(g *gitHub, _ *scriptRun) { g.release["assets"] = append(g.release["assets"].([]any), g.asset()) }, nil, "has no usable archive"},
		"preview":           {func(g *gitHub, _ *scriptRun) { g.release["prerelease"] = true }, nil, "only a preview"},
		"draft":             {func(g *gitHub, _ *scriptRun) { g.release["draft"] = true }, nil, "not published yet"},
		"odd tag":           {func(g *gitHub, _ *scriptRun) { g.release["tag_name"] = "v1.4.2/../../x" }, nil, "no usable version"},
		"other host": {func(g *gitHub, _ *scriptRun) {
			g.answer["/"+updates.PublicRepository+"/releases/download/v"+getVersion+"/"+updates.AssetName(getVersion)] = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://downloads.example.test/x?token=SECRET", http.StatusFound)
			}
		}, nil, "unexpected address, https://downloads.example.test/x."},
		"no TLS": {func(g *gitHub, _ *scriptRun) {
			g.answer["/stored"] = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, strings.Replace(g.server.URL, "https:", "http:", 1)+"/plain", http.StatusFound)
			}
		}, nil, "unexpected address"},
		"redirect loop": {func(g *gitHub, _ *scriptRun) {
			g.answer["/stored"] = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, g.server.URL+"/stored", http.StatusFound)
			}
		}, nil, "too often"},
		"untrusted server": {func(_ *gitHub, r *scriptRun) {
			empty := filepath.Join(r.dir, "empty.pem")
			require(r.t, os.WriteFile(empty, nil, 0o600))
			r.env = slices.DeleteFunc(r.env, func(e string) bool { return strings.Contains(e, "ca.pem") })
		}, nil, "certificate of the server could not be verified"},
		"no release":     {func(g *gitHub, _ *scriptRun) { g.answer[latest] = status(404) }, nil, "there is no release"},
		"no such one":    {nil, []string{"--version", "9.9.9"}, "there is no release 9.9.9"},
		"rate limit":     {func(g *gitHub, _ *scriptRun) { g.answer[latest] = status(403) }, nil, "--archive FILE --sha256 HEX"},
		"GitHub is down": {func(g *gitHub, _ *scriptRun) { g.answer[latest] = status(502) }, nil, "status 502"},
		"not JSON": {func(g *gitHub, _ *scriptRun) {
			g.answer[latest] = func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>sign in to the network</html>") }
		}, nil, "could not be read"},
		"cut JSON": {func(g *gitHub, _ *scriptRun) {
			g.answer[latest] = func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"tag_name":"v1.4.2"`) }
		}, nil, "could not be read"},
		"no connection": {func(g *gitHub, _ *scriptRun) { g.server.Close() }, nil, "no connection"},
		"processor":     {func(_ *gitHub, r *scriptRun) { r.stub("uname", "case $1 in -m) echo aarch64 ;; *) echo Linux ;; esac") }, nil, "has aarch64"},
		"not root":      {func(_ *gitHub, r *scriptRun) { r.stub("id", "echo 1000") }, nil, "Put sudo before sh"},
		"no systemd":    {func(_ *gitHub, r *scriptRun) { require(r.t, os.Remove(filepath.Join(r.dir, "systemd"))) }, nil, "does not run systemd"},
		"no space":      {func(_ *gitHub, r *scriptRun) { r.stub("df", "echo head; echo x 9 9 1024 1% /") }, nil, "MB are needed"},
		"no terminal":   {func(_ *gitHub, r *scriptRun) { require(r.t, os.Remove(filepath.Join(r.dir, "terminal"))) }, nil, "Add --unattended"},
		"proxy secret":  {nil, []string{"--proxy", "http://user:SECRET@proxy.example.test:3128"}, "visible to every account"},
		"proxy form":    {nil, []string{"--proxy", "proxy.example.test"}, "must look like"},
		"version form":  {nil, []string{"--version", "1.2;id"}, "must look like 1.2.3"},
		"missing value": {nil, []string{"--version"}, "needs a value"},
		"half offline":  {nil, []string{"--archive", "/x"}, "belong together"},
		"two sources":   {nil, []string{"--archive", "/x", "--sha256", strings.Repeat("0", 64), "--version", "1.4.2"}, "exclude each other"},
		"only a digest": {nil, []string{"--sha256", strings.Repeat("0", 64)}, "belong together"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newGitHub(t)
			r := newScriptRun(t, g)
			if tc.alter != nil {
				tc.alter(g, r)
			}
			out, err := r.run(tc.args...)
			if err == nil || name == "no terminal" && strings.Contains(out, "retry with:") || !strings.Contains(out, tc.want) || !strings.Contains(out, "Nothing on this server was changed") || r.started() != "" || strings.Contains(out, "SECRET") {
				t.Fatalf("want %q: %v\n%s\nstarted: %s", tc.want, err, out, r.started())
			}
		})
	}
	t.Run("a script that breaks off runs nothing", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		whole := strings.TrimSuffix(r.script, "\n")
		cuts := []int{len(whole) / 5, len(whole) / 3, len(whole) / 2}
		for at := strings.LastIndex(whole, "start \"$release"); at < len(whole); at++ {
			cuts = append(cuts, at)
		}
		for _, shell := range []string{"dash", "bash"} {
			for _, at := range cuts {
				cmd := exec.Command(shell, "-s", "--")
				cmd.Stdin, cmd.Env = strings.NewReader(whole[:at]), r.env
				if out, err := cmd.CombinedOutput(); err == nil || r.started() != "" || !strings.Contains(strings.ToLower(string(out)), "syntax error") && !strings.Contains(string(out), "unexpected EOF") {
					t.Fatalf("%s ran the script up to %q: %v\n%s", shell, whole[max(0, at-20):at], err, out)
				}
			}
		}
	})
	t.Run("a folder that is not the script's", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		r.keeps = true
		elsewhere := filepath.Join(r.dir, "elsewhere")
		file := filepath.Join(r.folder(), "important")
		for name, make := range map[string]func() error{
			"without the mark": func() error { return errors.Join(os.Mkdir(r.folder(), 0o700), os.WriteFile(file, nil, 0o600)) },
			"open to others": func() error {
				return errors.Join(os.Mkdir(r.folder(), 0o700), os.WriteFile(filepath.Join(r.folder(), folderMarker), nil, 0o600), os.WriteFile(file, nil, 0o600), os.Chmod(r.folder(), 0o755))
			},
			"a file": func() error { return os.WriteFile(r.folder(), []byte("important"), 0o600) },
			"a link": func() error {
				return errors.Join(os.Mkdir(elsewhere, 0o700), os.WriteFile(filepath.Join(elsewhere, folderMarker), nil, 0o600), os.WriteFile(filepath.Join(elsewhere, "important"), nil, 0o600), os.Symlink(elsewhere, r.folder()))
			},
		} {
			require(t, os.RemoveAll(r.folder()))
			require(t, make())
			out, err := r.run()
			if err == nil || !strings.Contains(out, "this script did not make it") || !strings.Contains(out, "Nothing on this server was changed") || r.started() != "" {
				t.Fatal(name, err, out)
			}
			if _, err := os.Lstat(r.folder()); err != nil {
				t.Fatal(name, "it was deleted")
			}
			if _, err := os.Stat(file); err != nil && name != "a file" {
				t.Fatal(name, "its content was deleted")
			}
		}
	})
}

func testScriptRecords(t *testing.T) {
	t.Parallel()
	t.Run("installed", func(t *testing.T) {
		g := newGitHub(t)
		r := newScriptRun(t, g)
		r.state(installed, "1.4.0")
		if out, err := r.run(); err == nil || !strings.Contains(out, "its program is missing") {
			t.Fatal(err, out)
		}
		// The installed program judges and answers; its result is the result.
		dir := filepath.Join(r.dir, "releases", "1.4.0")
		require(t, os.MkdirAll(dir, 0o700))
		require(t, os.WriteFile(filepath.Join(dir, "vernimp-installer"), []byte(standInInstaller), 0o700))
		r.env = append(r.env, "RESULT=7")
		out, err := r.run("--version", "1.4.0", "--listen", "10.0.0.9:8443")
		var exit *exec.ExitError
		if !asExit(err, &exit) || exit.ExitCode() != 7 || len(g.paths) != 0 {
			t.Fatal(err, out, g.paths)
		}
		if want := "install\n--release\n" + dir + "\n--listen\n10.0.0.9:8443\ninput:typed by a person\n"; r.started() != want {
			t.Fatalf("started with %q instead of %q", r.started(), want)
		}
		require(t, os.Remove(r.record))
		if out, err := r.run("--version", "1.5.0"); err == nil || !strings.Contains(out, "version 1.4.0 is installed already, not 1.5.0") || !strings.Contains(out, "Settings, Updates") || r.started() != "" {
			t.Fatal(err, out)
		}
		// With an archive its own installer compares.
		archive := filepath.Join(r.dir, "other.tar.gz")
		require(t, os.WriteFile(archive, g.archive, 0o600))
		if out, _ := r.run("--archive", archive, "--sha256", digest(g.archive)); !strings.Contains(r.started(), "\n"+digest(g.archive)+"\n") {
			t.Fatal(out)
		}
	})
	t.Run("killed before anything was set up", func(t *testing.T) {
		for name, marked := range map[string]bool{"while it worked": true, "right after the folder was made": false} {
			r := newScriptRun(t, newGitHub(t))
			require(t, os.Mkdir(r.folder(), 0o700))
			if marked {
				require(t, os.WriteFile(filepath.Join(r.folder(), folderMarker), nil, 0o600))
				require(t, os.WriteFile(filepath.Join(r.folder(), "half"), []byte("x"), 0o600))
			}
			if out, err := r.run(); err != nil || r.started() == "" || !strings.Contains(out, "stopped before anything was set up") {
				t.Fatal(name, err, out)
			}
		}
	})
	t.Run("interrupted", func(t *testing.T) {
		g := newGitHub(t)
		r := newScriptRun(t, g)
		r.state(initialized, getVersion)
		// A newer release must not replace the one that was started.
		g.release["tag_name"] = "v" + getVersion
		if out, err := r.run(); err != nil || r.started() == "" || !strings.HasSuffix(g.paths[0], "/tags/v"+getVersion) || !strings.Contains(out, "It continues now") {
			t.Fatal(err, out, g.paths)
		}
		if out, err := r.run("--version", "1.5.0"); err == nil || !strings.Contains(out, "can only continue with that version") {
			t.Fatal(err, out)
		}
	})
	t.Run("removal interrupted", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		r.state(purging, getVersion)
		if out, err := r.run(); err == nil || !strings.Contains(out, "uninstall --purge") || r.started() != "" {
			t.Fatal(err, out)
		}
	})
	t.Run("data kept", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		r.state(removed, "1.4.0")
		if out, err := r.run(); err != nil || r.started() == "" || !strings.Contains(out, "continues with it") {
			t.Fatal(err, out)
		}
	})
	t.Run("unreadable record", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		require(t, os.WriteFile(filepath.Join(r.dir, "etc", "state.json"), []byte("{"), 0o600))
		if out, err := r.run(); err == nil || !strings.Contains(out, "cannot be read") || r.started() != "" {
			t.Fatal(err, out)
		}
	})
	t.Run("the marker is deleted last", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		left := filepath.Join(r.dir, "left")
		r.stub("rm", `for last; do :; done
[ "${last##*/}" != .vernimp-setup ] || ls -A "$last" >>'`+left+`'
exec /bin/rm "$@"`)
		if out, err := r.run(); err != nil {
			t.Fatal(err, out)
		}
		if raw, err := os.ReadFile(left); err != nil || string(raw) != folderMarker+"\n" {
			t.Fatalf("a kill here leaves a folder without its marker, or more: %q %v", raw, err)
		}
	})
	t.Run("the installer outlives its shell", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		script := filepath.Join(r.dir, "script")
		require(t, os.WriteFile(script, []byte(r.script), 0o600))
		// The terminal is a pipe that stays open, so the installer waits.
		cmd := exec.Command("/bin/sh", "-c", `cd "$1" && rm terminal && mkfifo terminal && exec 8<>terminal || exit 1
/bin/sh -s <script >/dev/null 2>&1 8>&- &
n=0
until grep -q input: record 2>/dev/null; do n=$((n + 1)); [ $n -lt 300 ] || exit 2; sleep 0.1; done
kill -9 $!
wait $! 2>/dev/null
flock -n lock true && echo free || echo held
exec 8>&-
flock lock true`, "sh", r.dir)
		cmd.Env = append(r.env, "PATH=/usr/bin:/bin")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.HasSuffix(string(out), "held\n") {
			t.Fatal("a second run could delete the folder that is in use", err, string(out))
		}
	})
	t.Run("already running", func(t *testing.T) {
		r := newScriptRun(t, newGitHub(t))
		held := exec.Command("/usr/bin/flock", filepath.Join(r.dir, "lock"), "/bin/sh", "-c", "echo held; read x")
		in, err := held.StdinPipe()
		require(t, err)
		out, err := held.StdoutPipe()
		require(t, err)
		require(t, held.Start())
		_, err = io.ReadFull(out, make([]byte, 5))
		require(t, err)
		text, err := r.run()
		require(t, in.Close())
		_ = held.Wait()
		if err == nil || !strings.Contains(text, "another VERNIMP installation is running") || r.started() != "" {
			t.Fatal(err, text)
		}
	})
}

func testScriptOffline(t *testing.T) {
	t.Parallel()
	g := newGitHub(t)
	r := newScriptRun(t, g)
	archive := filepath.Join(r.dir, "vernimp archive.tar.gz")
	require(t, os.WriteFile(archive, g.archive, 0o600))
	if out, err := r.run("--archive", archive, "--sha256", strings.Repeat("0", 64)); err == nil || !strings.Contains(out, "is not the given one") || r.started() != "" {
		t.Fatal(err, out)
	}
	out, err := r.run("--archive", archive, "--sha256", "sha256:"+strings.ToUpper(digest(g.archive)))
	if err != nil || !strings.Contains(r.started(), digest(g.archive)) || len(g.paths) != 0 {
		t.Fatal(err, out, g.paths)
	}
	if _, err := os.Stat(archive); err != nil {
		t.Fatal("the archive of the person was removed", err)
	}
}

// wgetStandIn answers as GNU wget does with --server-response: the header
// lines go to the error output, and a status other than 200 ends with 8.
const wgetStandIn = `out= url=
for a in "$@"; do
	case $a in --output-document=*) out=${a#*=} ;; https://*) url=$a ;; esac
done
/usr/bin/curl --silent --dump-header "$out.head" --output "$out" "$url" || exit 4
sed 's/^/  /' "$out.head" >&2
grep -q '^HTTP/[0-9.]* 200' "$out.head" || exit 8`

func testScriptWget(t *testing.T) {
	t.Parallel()
	start := func(t *testing.T) (*gitHub, *scriptRun) {
		g := newGitHub(t)
		r := newScriptRun(t, g)
		// Only what the script asks for is there, and curl is not.
		for _, tool := range []string{"awk", "sha256sum", "tar", "gzip", "flock", "stat", "mkdir", "rmdir", "rm", "cp", "df", "tr", "cut", "wc", "cat", "sed", "grep", "head"} {
			path, err := exec.LookPath(tool)
			require(t, err)
			require(t, os.Symlink(path, filepath.Join(r.dir, "bin", tool)))
		}
		r.script = strings.Replace(r.script, ":/usr/bin:/bin'", "'", 1)
		r.stub("wget", wgetStandIn)
		return g, r
	}
	t.Run("installs", func(t *testing.T) {
		g, r := start(t)
		if out, err := r.run(); err != nil || !strings.Contains(r.started(), digest(g.archive)) {
			t.Fatal(err, out)
		}
	})
	t.Run("no release", func(t *testing.T) {
		_, r := start(t)
		if out, err := r.run("--version", "9.9.9"); err == nil || !strings.Contains(out, "there is no release 9.9.9") {
			t.Fatal(err, out)
		}
	})
	t.Run("changed bytes", func(t *testing.T) {
		g, r := start(t)
		g.archive = bytes.Clone(g.archive)
		g.archive[len(g.archive)-1] ^= 1
		if out, err := r.run(); err == nil || !strings.Contains(out, "is not the one GitHub publishes") || r.started() != "" {
			t.Fatal(err, out)
		}
	})
	t.Run("neither", func(t *testing.T) {
		_, r := start(t)
		require(t, os.Remove(filepath.Join(r.dir, "bin", "wget")))
		if out, err := r.run(); err == nil || !strings.Contains(out, "curl or wget is needed") {
			t.Fatal(err, out)
		}
	})
}

// Exercise the real traps and reporter in a private terminal. Only the
// unpack operation is replaced by a barrier, so signalling has no timing
// dependency on the size of the test archive.
func testScriptSignals(t *testing.T) {
	const drive = `
import os,pty,signal,sys,select
def expired(*args):
    raise TimeoutError((shell,mode,data[-200:]))
signal.signal(signal.SIGALRM,expired)
shell,script,archive,digest,folder=sys.argv[1:]
for mode,sig in [('pipe',signal.SIGINT),('lost',signal.SIGHUP),('term',signal.SIGTERM),('int',signal.SIGINT),('rapid',None)]:
    rd,wr=os.pipe()
    pid,fd=pty.fork()
    if pid==0:
        # Python ignores SIGPIPE. Start the shell like a real login shell.
        signal.signal(signal.SIGPIPE,signal.SIG_DFL)
        if mode=='pipe':
            os.dup2(wr,1)
            os.dup2(wr,2)
        os.close(rd); os.close(wr)
        os.environ['MODE']=mode
        os.execv(shell,[shell,script,'--archive',archive,'--sha256',digest])
    os.close(wr)
    source=rd if mode=='pipe' else fd
    data=b''
    try:
        signal.alarm(10)
        def until(marker):
            global data
            while marker not in data:
                assert select.select([source],[],[],6)[0], (shell,mode,data[-200:])
                chunk=os.read(source,4096)
                assert chunk,(shell,mode,data[-200:])
                data+=chunk
        until(b'READY:')
        until(b':END')
        if mode=='pipe':
            os.close(rd)
        elif mode!='rapid':
            until(b'Unpacking ... tick')
            reporter=int(data.split(b'READY:')[1].split(b':END')[0])
            assert not os.path.exists('/proc/%d/fd/9'%reporter)
        if mode=='lost':
            os.close(fd)
        elif sig:
            os.killpg(pid,sig)
        elif mode=='rapid':
            until(b'FINISHED')
        code=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
        signal.alarm(0)
        pid=None
        assert not os.path.exists(folder),(shell,mode,'stage left',code)
        assert code==(128+sig if sig else 0),(shell,mode,code,data[-300:])
        if mode in ('term','int'):
            until(b'Stopped.')
        if mode not in ('rapid','pipe'):
            assert not os.path.exists('/proc/%d'%reporter),(shell,mode,'reporter left')
    finally:
        if pid:
            os.killpg(pid,signal.SIGKILL)
            os.waitpid(pid,0)
        if mode!='lost':os.close(fd)
        if mode!='pipe':os.close(rd)
`
	for _, shell := range []string{"/bin/dash", "/bin/bash"} {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			g := newGitHub(t)
			r := newScriptRun(t, g)
			script := filepath.Join(r.dir, "get.sh")
			archive := filepath.Join(r.dir, "media.tar.gz")
			body := strings.Replace(r.script, "while sleep 5", "while sleep 0.05", 1)
			body = strings.Replace(body, `say "$1 ..."`, `say "$1 ... tick"`, 1)
			body = strings.Replace(body, "	progress Unpacking\n", `	progress Unpacking
	say "READY:$reporter:END"
	if [ "$MODE" = rapid ]; then
		i=0
		while [ "$i" -lt 32 ]; do
			end_progress
			progress Unpacking
			i=$((i+1))
		done
		end_progress
		say FINISHED
		exit 0
	fi
	read -r ignored
`, 1)
			require(t, os.WriteFile(script, []byte(body), 0600))
			require(t, os.WriteFile(archive, g.archive, 0600))
			cmd := exec.CommandContext(t.Context(), "python3", "-I", "-c", drive, shell, script, archive, digest(g.archive), r.folder())
			cmd.Env = r.env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}

func testScriptRecovery(t *testing.T) {
	g := newGitHub(t)
	r := newScriptRun(t, g)
	archive := filepath.Join(r.dir, "media.tar.gz")
	require(t, os.WriteFile(archive, g.archive, 0600))
	for _, args := range [][]string{{"--version"}, {"--archive", archive}, {"--archive", archive, "--sha256", strings.Repeat("0", 64)}} {
		out, err := r.run(args...)
		if err == nil || strings.Contains(out, "retry with:") {
			t.Fatal(args, err, out)
		}
	}
	r.state(initialized, "1.2.3")
	if out, err := r.run("--version", "1.2.4"); err == nil || strings.Contains(out, "retry with:") {
		t.Fatal(err, out)
	}
	require(t, os.WriteFile(filepath.Join(r.dir, "installed"), []byte("not executed"), 0700))
	for _, v := range []string{"0.1.53", "0.1.54", "0.2.0"} {
		r.state(installed, v)
		out, err := r.run("--version", "1.2.3")
		if err == nil || strings.Contains(out, "status --redacted") != (v != "0.1.53") || strings.Contains(out, "Do not share") != (v == "0.1.53") {
			t.Fatal(v, err, out)
		}
	}
}
